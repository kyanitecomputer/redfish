package update

import (
	"context"
	"net/http"
	"strings"

	"src.kyanite.computer/redfish/gen"
	"src.kyanite.computer/redfish/odata"
	"src.kyanite.computer/redfish/server"
)

// ActivateURI is the target of the UpdateService.Activate action.
const ActivateURI = ServiceURI + "/Actions/UpdateService.Activate"

// Activator is implemented by backends that can activate staged images, for
// example by switching the boot slot. The service only offers the Activate
// actions when its backend implements it and, for an OptionalActivator,
// Activates reports true.
type Activator interface {
	// Activate activates the staged images, given as @odata.id of inventory
	// items, on devices, given as @odata.id of the devices; no devices means all
	// applicable ones. It runs in a task like Installer.Install, and never
	// concurrently with it.
	Activate(ctx context.Context, images, devices []string, progress func(percent int)) error
}

// OptionalActivator is implemented by Activators that may be unable to
// activate, such as Joined when none of its backends activates. The service
// offers activation only when Activates reports true.
type OptionalActivator interface {
	Activator
	Activates() bool
}

// ItemActivator is implemented by Activators that can activate only some of
// their inventory items. The service advertises SoftwareInventory.Activate
// only on the items for which CanActivate reports true, and refuses
// UpdateService.Activate for the others.
type ItemActivator interface {
	Activator
	// CanActivate reports whether the inventory item with the @odata.id
	// image can be activated.
	CanActivate(ctx context.Context, image string) bool
}

// activatorOf returns b as an Activator, unless it is none or an
// OptionalActivator that cannot activate.
func activatorOf(b Backend) (Activator, bool) {
	act, ok := b.(Activator)
	if oa, isOptional := b.(OptionalActivator); ok && isOptional && !oa.Activates() {
		return nil, false
	}
	return act, ok
}

// canActivate reports whether act can activate the inventory item image.
func canActivate(ctx context.Context, act Activator, image string) bool {
	if ia, ok := act.(ItemActivator); ok {
		return ia.CanActivate(ctx, image)
	}
	return true
}

// ActivateUpdateService implements gen.ActivateUpdateServiceProvider: it
// activates the staged images listed in Targets.
func (s *Service) ActivateUpdateService(ctx context.Context, params *gen.UpdateServiceActivateParameters) (*server.ActionResult, error) {
	ctx = withInventories(ctx)
	if len(params.Targets) == 0 {
		return nil, &server.Error{
			Status:    http.StatusBadRequest,
			MessageID: odata.MsgActionParameterMissing,
			Message:   "The action UpdateService.Activate requires the parameter Targets to be present in the request body.",
		}
	}
	images := odata.Strings(params.Targets)
	act, ok := activatorOf(s.backend)
	if !ok {
		return nil, unsupported("activation")
	}
	for _, image := range images {
		if !canActivate(ctx, act, image) {
			return nil, unsupported("activation")
		}
	}
	return s.activate(ctx, images, nil)
}

// ActivateSoftwareInventory implements gen.ActivateSoftwareInventoryProvider:
// it activates the staged image of one inventory item on the devices listed in
// Targets.
func (s *Service) ActivateSoftwareInventory(ctx context.Context, p server.Params, params *gen.SoftwareInventoryActivateParameters) (*server.ActionResult, error) {
	ctx = withInventories(ctx)
	image := strings.TrimSuffix(p.Path(), "/Actions/SoftwareInventory.Activate")
	item, err := s.GetSoftwareInventory(ctx, p)
	if err != nil {
		return nil, err
	}
	if item == nil {
		return nil, &server.Error{
			Status:    http.StatusNotFound,
			MessageID: odata.MsgResourceMissingAtURI,
			Message:   "The resource at URI '" + image + "' was not found.",
		}
	}
	if act, ok := activatorOf(s.backend); !ok || !canActivate(ctx, act, image) {
		return nil, unsupported("activation")
	}
	return s.activate(ctx, []string{image}, odata.Strings(params.Targets))
}

func (s *Service) activate(ctx context.Context, images, devices []string) (*server.ActionResult, error) {
	act, ok := activatorOf(s.backend)
	if !ok {
		return nil, unsupported("activation")
	}
	return s.start(ctx, "Activate", func(ctx context.Context, progress func(int)) error {
		return act.Activate(ctx, images, devices, progress)
	})
}
