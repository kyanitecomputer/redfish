// Package update serves the Redfish UpdateService and the firmware and software
// inventory on top of a pluggable Backend.
//
// The package is independent of the operating system: everything that touches
// flash, boot slots, or update tooling lives in the Backend, so the same service
// runs on Linux (for example with a RAUC or Intel RSU backend) and on bare-metal
// TamaGo.
package update

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"

	"src.kyanite.computer/redfish/gen"
	"src.kyanite.computer/redfish/odata"
	"src.kyanite.computer/redfish/server"
	"src.kyanite.computer/redfish/task"
)

// URIs of the resources the service serves.
const (
	ServiceURI           = "/redfish/v1/UpdateService"
	FirmwareInventoryURI = ServiceURI + "/FirmwareInventory"
	SoftwareInventoryURI = ServiceURI + "/SoftwareInventory"
	SimpleUpdateURI      = ServiceURI + "/Actions/UpdateService.SimpleUpdate"
)

// Inventory lists the components a backend reports. Each entry needs an Id
// unique within its list; the service derives @odata.id from it.
type Inventory struct {
	Firmware []*gen.SoftwareInventory
	Software []*gen.SoftwareInventory
}

// Backend provides the platform-specific side of the update service.
type Backend interface {
	// Inventory returns the current firmware and software inventory.
	Inventory(ctx context.Context) (*Inventory, error)
}

// Image is an update image. A SimpleUpdate request sets URI, and optionally
// credentials, leaving the transfer to the backend; a push update sets Body.
type Image struct {
	URI      string
	Username string
	Password string
	Body     io.Reader
}

// Request carries the parameters common to all update methods.
type Request struct {
	// Targets lists the @odata.id of the resources to update; when empty the
	// backend chooses the applicable targets.
	Targets []string
	// ExcludeTargets lists the @odata.id of resources not to update.
	ExcludeTargets []string
	// ForceUpdate requests the update even if the image is not newer.
	ForceUpdate bool
	// Stage requests the image to be staged but not activated.
	Stage bool
	// ApplyTime is when the client wants the new image to start, empty if it did
	// not say: Immediate resets the updated device once the image is installed,
	// OnReset leaves that to the client. Only a push update has it, with one of
	// these two. A backend refuses what it cannot do.
	ApplyTime gen.UpdateServiceApplyTime
}

// Installer is implemented by backends that can install update images. The
// service only offers the update actions when its backend implements it and,
// for an OptionalInstaller, Installs reports true.
type Installer interface {
	// Install installs img and reports its progress in percent. It runs in a
	// task; returning a *server.Error chooses the error a client reads from the
	// task monitor. ctx has the values of the request, such as the principal of
	// package auth, and outlives it. Only one Install runs at a time.
	Install(ctx context.Context, img Image, req Request, progress func(percent int)) error
}

// OptionalInstaller is implemented by Installers that may be unable to
// install, for example for lack of configuration, or Joined when none of its
// backends installs. The service offers updates only when Installs reports
// true, and Joined sends updates without targets only to such a backend.
type OptionalInstaller interface {
	Installer
	Installs() bool
}

// installerOf returns b as an Installer, unless it is none or an
// OptionalInstaller that cannot install.
func installerOf(b Backend) (Installer, bool) {
	inst, ok := b.(Installer)
	if oi, isOptional := b.(OptionalInstaller); ok && isOptional && !oi.Installs() {
		return nil, false
	}
	return inst, ok
}

// Validator is implemented by Installers that support only some update
// requests. The service calls Validate before it starts an update and answers
// its error, typically a 400 *server.Error, instead of starting a task.
// Validate must not read img.Body.
type Validator interface {
	Validate(ctx context.Context, img Image, req Request) error
}

// Service implements the generated UpdateService and SoftwareInventory
// providers on top of a Backend, running updates as tasks.
type Service struct {
	// MaxImageSizeBytes limits the size of pushed update images; zero means
	// no limit. Set it before Register.
	MaxImageSizeBytes int64

	backend Backend
	tasks   *task.Manager

	mu      sync.Mutex
	enabled bool
	stopped int // Stops not yet resumed
	busy    bool
}

// New returns a Service backed by b that runs updates as tasks of tasks.
func New(b Backend, tasks *task.Manager) *Service {
	return &Service{backend: b, tasks: tasks, enabled: true}
}

// Register wires the UpdateService, the inventory collections and members, and
// the update actions the backend supports into mux.
func (s *Service) Register(mux *http.ServeMux) {
	gen.RegisterUpdateService(mux, s)
	gen.RegisterSoftwareInventoryCollection(mux, s)
	gen.RegisterSoftwareInventory(mux, s)
	if _, ok := installerOf(s.backend); ok {
		gen.RegisterSimpleUpdateUpdateService(mux, s)
		server.Handle(mux, http.MethodPost, MultipartPushURI, s.servePush)
	}
	if _, ok := activatorOf(s.backend); ok {
		gen.RegisterActivateUpdateService(mux, s)
		gen.RegisterActivateSoftwareInventory(mux, s)
	}
}

// GetUpdateService implements gen.UpdateServiceProvider.
func (s *Service) GetUpdateService(_ context.Context) (*gen.UpdateService, error) {
	s.mu.Lock()
	enabled := s.enabled && s.stopped == 0
	s.mu.Unlock()
	us := &gen.UpdateService{
		Id:                "UpdateService",
		Name:              "Update Service",
		ServiceEnabled:    &enabled,
		FirmwareInventory: odata.Link(FirmwareInventoryURI),
		SoftwareInventory: odata.Link(SoftwareInventoryURI),
	}
	actions := &gen.UpdateServiceActions{}
	if _, ok := installerOf(s.backend); ok {
		actions.SimpleUpdate = &odata.ActionTarget{Target: SimpleUpdateURI}
		us.Actions = actions
		us.MultipartHttpPushUri = MultipartPushURI
		if size := s.MaxImageSizeBytes; size > 0 {
			us.MaxImageSizeBytes = &size
		}
	}
	if _, ok := activatorOf(s.backend); ok {
		actions.Activate = &odata.ActionTarget{Target: ActivateURI}
		us.Actions = actions
	}
	return us, nil
}

// SimpleUpdateUpdateService implements gen.SimpleUpdateUpdateServiceProvider:
// it hands the image URI to the backend's Installer in a new task.
func (s *Service) SimpleUpdateUpdateService(ctx context.Context, params *gen.UpdateServiceSimpleUpdateParameters) (*server.ActionResult, error) {
	const action = "UpdateService.SimpleUpdate"
	if params.ImageURI == nil || *params.ImageURI == "" {
		return nil, &server.Error{
			Status:    http.StatusBadRequest,
			MessageID: odata.MsgActionParameterMissing,
			Message:   "The action " + action + " requires the parameter ImageURI to be present in the request body.",
		}
	}
	if params.LocalImage != nil && *params.LocalImage {
		return nil, &server.Error{
			Status:    http.StatusBadRequest,
			MessageID: odata.MsgActionParameterNotSupported,
			Message:   "The parameter LocalImage for the action " + action + " is not supported on the target resource.",
		}
	}
	img := Image{URI: imageURI(*params.ImageURI, params.TransferProtocol)}
	if params.Username != nil {
		img.Username = *params.Username
	}
	if params.Password != nil {
		img.Password = *params.Password
	}
	req := Request{
		Targets:        params.Targets,
		ExcludeTargets: params.ExcludeTargets,
		ForceUpdate:    params.ForceUpdate != nil && *params.ForceUpdate,
		Stage:          params.Stage != nil && *params.Stage,
	}
	if err := s.validate(ctx, img, req); err != nil {
		return nil, err
	}
	inst, ok := installerOf(s.backend)
	if !ok {
		return nil, unsupported("update")
	}
	return s.start(ctx, "Simple Update", func(ctx context.Context, progress func(int)) error {
		return inst.Install(ctx, img, req, progress)
	})
}

// imageURI combines a SimpleUpdate ImageURI with the deprecated
// TransferProtocol parameter, which applies only to URIs without a scheme.
func imageURI(uri string, proto *gen.UpdateServiceTransferProtocolType) string {
	if proto == nil || *proto == "" || strings.Contains(uri, "://") {
		return uri
	}
	return strings.ToLower(string(*proto)) + "://" + uri
}

// validate checks an update request with the backend's Validator, if any.
func (s *Service) validate(ctx context.Context, img Image, req Request) error {
	if v, ok := s.backend.(Validator); ok {
		return v.Validate(withInventories(ctx), img, req)
	}
	return nil
}

// Busy reports whether an update or activation is running. To refuse a reset
// that would cut one off, use Stop.
func (s *Service) Busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.busy
}

// Stop disables updates unless one is running, and reports whether it did:
// call it before a reset or reboot that would cut an update off, and refuse
// the reset if it returns false. Starting an update checks the same state
// under the same lock, so none can start between Stop and the reboot.
// ServiceEnabled reads false until Resume, and a client cannot set it. Stops
// count: the service stays stopped until each successful Stop is resumed, so
// two resets that both stop it do not resume it for each other.
func (s *Service) Stop() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return false
	}
	s.stopped++
	return true
}

// Resume undoes one successful Stop, for example when the reboot failed; call
// it only after Stop returned true, once. Once all are undone,
// ServiceEnabled is what it was before Stop, or false if a client disabled
// the service while it was stopped.
func (s *Service) Resume() {
	s.mu.Lock()
	if s.stopped > 0 {
		s.stopped--
	}
	s.mu.Unlock()
}

// start runs an update operation as a task, rejecting it while the service is
// disabled or stopped, or another update is running. fn gets the values of ctx,
// the context of the request.
func (s *Service) start(ctx context.Context, name string, fn task.Func) (*server.ActionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.stopped > 0 || s.busy {
		reason := "The update service is disabled."
		switch {
		case s.busy:
			reason = "Another update is in progress."
		case s.stopped > 0:
			reason = "The update service is stopped for a reset."
		}
		return nil, &server.Error{
			Status:    http.StatusServiceUnavailable,
			MessageID: odata.MsgServiceTemporarilyUnavailable,
			Message:   "The service is temporarily unavailable. " + reason,
		}
	}
	s.busy = true
	return s.tasks.Start(name, func(task context.Context, progress func(int)) error {
		defer func() {
			s.mu.Lock()
			s.busy = false
			s.mu.Unlock()
		}()
		return fn(taskContext{task, ctx}, progress)
	}), nil
}

// taskContext is the context of a task with the values of the request that
// started it.
type taskContext struct {
	context.Context
	request context.Context
}

func (c taskContext) Value(key any) any {
	if key == (inventoriesKey{}) {
		return nil // the task has to see the current inventory
	}
	if v := c.Context.Value(key); v != nil {
		return v
	}
	return c.request.Value(key)
}

// PatchUpdateService implements gen.UpdateServiceProvider. Only ServiceEnabled
// is writable.
func (s *Service) PatchUpdateService(ctx context.Context, patch *gen.UpdateServicePatch) (*gen.UpdateService, error) {
	switch {
	case patch.HttpPushUriTargetsBusy != nil:
		return nil, server.NotWritable("HttpPushUriTargetsBusy")
	case patch.HttpPushUriOptionsBusy != nil:
		return nil, server.NotWritable("HttpPushUriOptionsBusy")
	case patch.VerifyRemoteServerCertificate != nil:
		return nil, server.NotWritable("VerifyRemoteServerCertificate")
	case patch.VerifyRemoteServerSSHKey != nil:
		return nil, server.NotWritable("VerifyRemoteServerSSHKey")
	}
	if patch.ServiceEnabled != nil {
		s.mu.Lock()
		refused := s.stopped > 0 && *patch.ServiceEnabled
		if !refused {
			s.enabled = *patch.ServiceEnabled
		}
		s.mu.Unlock()
		if refused {
			return nil, &server.Error{
				Status:    http.StatusServiceUnavailable,
				MessageID: odata.MsgServiceTemporarilyUnavailable,
				Message:   "The service is temporarily unavailable. The update service is stopped for a reset.",
			}
		}
	}
	return s.GetUpdateService(ctx)
}

// ListSoftwareInventory implements gen.SoftwareInventoryCollectionProvider for
// both the firmware and the software inventory.
func (s *Service) ListSoftwareInventory(ctx context.Context, p server.Params) ([]string, error) {
	items, base, err := s.inventory(ctx, p)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i] = base + "/" + it.Id
	}
	return ids, nil
}

// GetSoftwareInventory implements gen.SoftwareInventoryProvider.
func (s *Service) GetSoftwareInventory(ctx context.Context, p server.Params) (*gen.SoftwareInventory, error) {
	ctx = withInventories(ctx)
	items, base, err := s.inventory(ctx, p)
	if err != nil {
		return nil, err
	}
	id := p.Get("SoftwareInventoryId")
	for _, it := range items {
		if it.Id != id {
			continue
		}
		c := *it
		c.ODataID = base + "/" + id
		// The service sets Activate, also over one the backend supplies.
		act, ok := activatorOf(s.backend)
		actions := gen.SoftwareInventoryActions{}
		if c.Actions != nil {
			actions = *c.Actions
		}
		actions.Activate = nil
		if ok && canActivate(ctx, act, c.ODataID) {
			actions.Activate = &odata.ActionTarget{Target: c.ODataID + "/Actions/SoftwareInventory.Activate"}
		}
		if c.Actions != nil || actions.Activate != nil {
			c.Actions = &actions
		}
		return &c, nil
	}
	return nil, nil
}

// PatchSoftwareInventory implements gen.SoftwareInventoryProvider. No
// inventory property is writable.
func (s *Service) PatchSoftwareInventory(ctx context.Context, p server.Params, patch *gen.SoftwareInventoryPatch) (*gen.SoftwareInventory, error) {
	if patch.WriteProtected != nil {
		return nil, server.NotWritable("WriteProtected")
	}
	return s.GetSoftwareInventory(ctx, p)
}

// inventory returns the inventory list the matched route belongs to and the URI
// of its collection.
func (s *Service) inventory(ctx context.Context, p server.Params) ([]*gen.SoftwareInventory, string, error) {
	var base string
	switch {
	case strings.HasPrefix(p.URI, FirmwareInventoryURI):
		base = FirmwareInventoryURI
	case strings.HasPrefix(p.URI, SoftwareInventoryURI):
		base = SoftwareInventoryURI
	default:
		return nil, "", &server.Error{
			Status:    http.StatusNotFound,
			MessageID: odata.MsgResourceMissingAtURI,
			Message:   "The resource at URI '" + p.Path() + "' was not found.",
		}
	}
	inv, err := s.backend.Inventory(ctx)
	if err != nil {
		return nil, "", err
	}
	if inv == nil {
		return nil, base, nil
	}
	if base == FirmwareInventoryURI {
		return inv.Firmware, base, nil
	}
	return inv.Software, base, nil
}
