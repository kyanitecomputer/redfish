package main

import (
	"context"
	"maps"
	"net/http"
	"slices"

	"src.kyanite.computer/redfish/gen"
	"src.kyanite.computer/redfish/odata"
	"src.kyanite.computer/redfish/server"
	"src.kyanite.computer/redfish/update"
)

// This file implements the additional resources required by the OCP Baseline
// Hardware Management profile: the Manager with its network protocol,
// Ethernet interfaces and logs, and the Chassis subsystems, sensors and
// controls; accounts and sessions are served by the auth package. Data is static; a real BMC would source it
// from hardware and persistent configuration.
//
// Parameterized resources receive a server.Params carrying the path segments of
// the matched route (for example "ManagerId").

// --- Managers ---------------------------------------------------------------

func (b *backend) ListManager(_ context.Context) ([]string, error) {
	return []string{"/redfish/v1/Managers/bmc"}, nil
}

func (b *backend) GetManager(_ context.Context, p server.Params) (*gen.Manager, error) {
	if p.Get("ManagerId") != "bmc" {
		return nil, nil
	}
	return &gen.Manager{
		Id:                 "bmc",
		Name:               "Manager",
		ManagerType:        gen.ManagerTypeBMC,
		UUID:               "92384634-2938-2342-8820-489239905431",
		FirmwareVersion:    "1.0.0",
		Status:             &gen.ResourceStatus{State: gen.ResourceStateEnabled, Health: gen.ResourceHealthOK},
		NetworkProtocol:    odata.Link("/redfish/v1/Managers/bmc/NetworkProtocol"),
		EthernetInterfaces: odata.Link("/redfish/v1/Managers/bmc/EthernetInterfaces"),
		LogServices:        odata.Link("/redfish/v1/Managers/bmc/LogServices"),
		Links: &gen.ManagerLinks{
			ActiveSoftwareImage: odata.Link(update.FirmwareInventoryURI + "/" + bmcFirmwareID),
			SoftwareImages:      []odata.Link{odata.Link(update.FirmwareInventoryURI + "/" + bmcFirmwareID)},
		},
		Actions: &gen.ManagerActions{
			Reset: &odata.ActionTarget{Target: "/redfish/v1/Managers/bmc/Actions/Manager.Reset"},
		},
	}, nil
}

// ResetManager performs the #Manager.Reset action, which the OCP profile
// requires with ForceRestart. The example has nothing to restart; a real BMC
// would answer first and then reboot itself. Without a ResetType it restarts
// gracefully.
func (b *backend) ResetManager(_ context.Context, p server.Params, params *gen.ManagerResetParameters) (*server.ActionResult, error) {
	if p.Get("ManagerId") != "bmc" {
		return nil, &server.Error{
			Status:    http.StatusNotFound,
			MessageID: odata.MsgResourceMissingAtURI,
			Message:   "The resource at URI '" + p.Path() + "' was not found.",
		}
	}
	if params.ResetType != nil {
		switch rt := *params.ResetType; rt {
		case gen.ResourceResetTypeForceRestart, gen.ResourceResetTypeGracefulRestart:
		default:
			return nil, &server.Error{
				Status:    http.StatusBadRequest,
				MessageID: odata.MsgActionParameterValueFormatError,
				Message:   "The value " + string(rt) + " for the parameter ResetType in the action Manager.Reset is not supported.",
			}
		}
	}
	return nil, nil
}

func (b *backend) PatchManager(ctx context.Context, p server.Params, _ *gen.ManagerPatch) (*gen.Manager, error) {
	return b.GetManager(ctx, p)
}

func (b *backend) GetManagerNetworkProtocol(_ context.Context, p server.Params) (*gen.ManagerNetworkProtocol, error) {
	if p.Get("ManagerId") != "bmc" {
		return nil, nil
	}
	return &gen.ManagerNetworkProtocol{
		Id:       "NetworkProtocol",
		Name:     "Manager Network Protocol",
		HostName: "cairn-bmc",
		FQDN:     "cairn-bmc.local",
		Status:   &gen.ResourceStatus{State: gen.ResourceStateEnabled, Health: gen.ResourceHealthOK},
		HTTPS:    &gen.ManagerNetworkProtocolHTTPSProtocol{ProtocolEnabled: new(true), Port: new(int64(443))},
	}, nil
}

func (b *backend) PatchManagerNetworkProtocol(ctx context.Context, p server.Params, _ *gen.ManagerNetworkProtocolPatch) (*gen.ManagerNetworkProtocol, error) {
	return b.GetManagerNetworkProtocol(ctx, p)
}

// --- Chassis subsystems, sub-collections, and metrics -----------------------

func (b *backend) GetThermalSubsystem(_ context.Context, p server.Params) (*gen.ThermalSubsystem, error) {
	if !b.hasChassis(p) {
		return nil, nil
	}
	return &gen.ThermalSubsystem{
		Id:     "ThermalSubsystem",
		Name:   "Thermal Subsystem",
		Status: &gen.ResourceStatus{State: gen.ResourceStateEnabled, Health: gen.ResourceHealthOK},
		Fans:   odata.Link(fansURI),
	}, nil
}

func (b *backend) PatchThermalSubsystem(ctx context.Context, p server.Params, _ *gen.ThermalSubsystemPatch) (*gen.ThermalSubsystem, error) {
	return b.GetThermalSubsystem(ctx, p)
}

func (b *backend) GetPowerSubsystem(_ context.Context, p server.Params) (*gen.PowerSubsystem, error) {
	if !b.hasChassis(p) {
		return nil, nil
	}
	return &gen.PowerSubsystem{
		Id:     "PowerSubsystem",
		Name:   "Power Subsystem",
		Status: &gen.ResourceStatus{State: gen.ResourceStateEnabled, Health: gen.ResourceHealthOK},
	}, nil
}

const (
	sensorsURI = "/redfish/v1/Chassis/1/Sensors"
	fansURI    = "/redfish/v1/Chassis/1/ThermalSubsystem/Fans"
)

// errNotWritable is the answer to a PATCH of a property that the schema makes
// writable and this service does not.
var errNotWritable = &server.Error{
	Status:    http.StatusBadRequest,
	MessageID: odata.MsgPropertyNotWritable,
	Message:   "The properties of this resource cannot be changed.",
}

// sensors returns the made-up sensors by Id. The inlet sensor cannot be read:
// it has a state that says so and no Reading.
func sensors() map[string]*gen.Sensor {
	return map[string]*gen.Sensor{
		"cpu": {
			Id:              "cpu",
			Name:            "CPU Temperature",
			ReadingType:     gen.SensorReadingTypeTemperature,
			Reading:         new(48.5),
			ReadingUnits:    "Cel",
			PhysicalContext: gen.PhysicalContextCPU,
			Status:          &gen.ResourceStatus{State: gen.ResourceStateEnabled, Health: gen.ResourceHealthOK},
			Thresholds: &gen.SensorThresholds{
				UpperCaution:  &gen.SensorThreshold{Reading: new(88.0)},
				UpperCritical: &gen.SensorThreshold{Reading: new(93.0)},
			},
		},
		"inlet": {
			Id:              "inlet",
			Name:            "Inlet Temperature",
			ReadingType:     gen.SensorReadingTypeTemperature,
			ReadingUnits:    "Cel",
			PhysicalContext: gen.PhysicalContextIntake,
			Status:          &gen.ResourceStatus{State: gen.ResourceStateUnavailableOffline},
		},
		"fan1": {
			Id:              "fan1",
			Name:            "Fan 1 Speed",
			ReadingType:     gen.SensorReadingTypePercent,
			Reading:         new(40.0),
			ReadingUnits:    "%",
			SpeedRPM:        new(3200.0),
			PhysicalContext: gen.PhysicalContextFan,
			Status:          &gen.ResourceStatus{State: gen.ResourceStateEnabled, Health: gen.ResourceHealthOK},
		},
	}
}

func (b *backend) ListSensor(_ context.Context, p server.Params) ([]string, error) {
	if !b.hasChassis(p) {
		return nil, notFound(p)
	}
	uris := []string{}
	for _, id := range slices.Sorted(maps.Keys(sensors())) {
		uris = append(uris, sensorsURI+"/"+id)
	}
	return uris, nil
}

func (b *backend) GetSensor(_ context.Context, p server.Params) (*gen.Sensor, error) {
	if !b.hasChassis(p) {
		return nil, nil
	}
	return sensors()[p.Get("SensorId")], nil
}

func (b *backend) PatchSensor(ctx context.Context, p server.Params, patch *gen.SensorPatch) (*gen.Sensor, error) {
	if *patch != (gen.SensorPatch{}) {
		return nil, errNotWritable
	}
	return b.GetSensor(ctx, p)
}

func (b *backend) ListFan(_ context.Context, p server.Params) ([]string, error) {
	if !b.hasChassis(p) {
		return nil, notFound(p)
	}
	return []string{fansURI + "/1"}, nil
}

func (b *backend) GetFan(_ context.Context, p server.Params) (*gen.Fan, error) {
	if !b.hasChassis(p) || p.Get("FanId") != "1" {
		return nil, nil
	}
	speed := sensors()["fan1"]
	return &gen.Fan{
		Id:              "1",
		Name:            "Fan 1",
		PhysicalContext: gen.PhysicalContextChassis,
		Status:          speed.Status,
		SpeedPercent: &gen.SensorFanExcerpt{
			DataSourceUri: sensorsURI + "/fan1",
			Reading:       speed.Reading,
			SpeedRPM:      speed.SpeedRPM,
		},
	}, nil
}

func (b *backend) PatchFan(ctx context.Context, p server.Params, patch *gen.FanPatch) (*gen.Fan, error) {
	if *patch != (gen.FanPatch{}) {
		return nil, errNotWritable
	}
	return b.GetFan(ctx, p)
}

func (b *backend) ListControl(_ context.Context, _ server.Params) ([]string, error) {
	return []string{}, nil
}

func (b *backend) GetEnvironmentMetrics(_ context.Context, _ server.Params) (*gen.EnvironmentMetrics, error) {
	cpu, fan := sensors()["cpu"], sensors()["fan1"]
	return &gen.EnvironmentMetrics{
		Id:   "EnvironmentMetrics",
		Name: "Environment Metrics",
		TemperatureCelsius: &gen.SensorExcerpt{
			DataSourceUri: sensorsURI + "/cpu",
			Reading:       cpu.Reading,
		},
		FanSpeedsPercent: []gen.SensorFanArrayExcerpt{{
			DataSourceUri: sensorsURI + "/fan1",
			DeviceName:    fan.Name,
			Reading:       fan.Reading,
			SpeedRPM:      fan.SpeedRPM,
		}},
	}, nil
}

// --- Manager sub-resources --------------------------------------------------

func (b *backend) ListEthernetInterface(_ context.Context, p server.Params) ([]string, error) {
	if p.Get("ManagerId") != "bmc" {
		return []string{}, nil
	}
	return []string{"/redfish/v1/Managers/bmc/EthernetInterfaces/eth0"}, nil
}

func (b *backend) GetEthernetInterface(_ context.Context, p server.Params) (*gen.EthernetInterface, error) {
	if p.Get("ManagerId") != "bmc" || p.Get("EthernetInterfaceId") != "eth0" {
		return nil, nil
	}
	return &gen.EthernetInterface{
		Id:               "eth0",
		Name:             "Manager Ethernet Interface",
		MACAddress:       "AA:BB:CC:DD:EE:00",
		SpeedMbps:        new(int64(1000)),
		InterfaceEnabled: new(true),
		LinkStatus:       gen.EthernetInterfaceLinkStatusLinkUp,
		Status:           &gen.ResourceStatus{State: gen.ResourceStateEnabled, Health: gen.ResourceHealthOK},
		HostName:         "cairn-bmc",
		FQDN:             "cairn-bmc.local",
		NameServers:      []string{"192.0.2.53"},
		IPv4Addresses: []gen.IPAddressesIPv4Address{{
			Address:       "192.0.2.10",
			SubnetMask:    "255.255.255.0",
			Gateway:       "192.0.2.1",
			AddressOrigin: gen.IPAddressesIPv4AddressOriginStatic,
		}},
	}, nil
}

func (b *backend) PatchEthernetInterface(ctx context.Context, p server.Params, _ *gen.EthernetInterfacePatch) (*gen.EthernetInterface, error) {
	return b.GetEthernetInterface(ctx, p)
}

func (b *backend) ListLogService(_ context.Context, p server.Params) ([]string, error) {
	if p.Get("ManagerId") != "bmc" {
		return []string{}, nil
	}
	return []string{"/redfish/v1/Managers/bmc/LogServices/Log"}, nil
}

func (b *backend) GetLogService(_ context.Context, p server.Params) (*gen.LogService, error) {
	if p.Get("ManagerId") != "bmc" || p.Get("LogServiceId") != "Log" {
		return nil, nil
	}
	return &gen.LogService{
		Id:             "Log",
		Name:           "Manager Log Service",
		ServiceEnabled: new(true),
		Entries:        odata.Link("/redfish/v1/Managers/bmc/LogServices/Log/Entries"),
	}, nil
}

func (b *backend) PatchLogService(ctx context.Context, p server.Params, _ *gen.LogServicePatch) (*gen.LogService, error) {
	return b.GetLogService(ctx, p)
}

func (b *backend) ListLogEntry(ctx context.Context, p server.Params) ([]*gen.LogEntry, error) {
	if p.Get("ManagerId") != "bmc" || p.Get("LogServiceId") != "Log" {
		return nil, nil
	}
	// AutoExpand collection: return fully-populated members with ODataID set.
	e := b.logEntry("1")
	e.ODataID = "/redfish/v1/Managers/bmc/LogServices/Log/Entries/1"
	return []*gen.LogEntry{e}, nil
}

func (b *backend) GetLogEntry(_ context.Context, p server.Params) (*gen.LogEntry, error) {
	if p.Get("ManagerId") != "bmc" || p.Get("LogServiceId") != "Log" || p.Get("LogEntryId") != "1" {
		return nil, nil
	}
	return b.logEntry("1"), nil
}

func (b *backend) PatchLogEntry(ctx context.Context, p server.Params, _ *gen.LogEntryPatch) (*gen.LogEntry, error) {
	return b.GetLogEntry(ctx, p)
}

func (b *backend) logEntry(id string) *gen.LogEntry {
	return &gen.LogEntry{
		Id:        id,
		Name:      "Log Entry " + id,
		Created:   "2026-06-11T00:00:00Z",
		EntryType: gen.LogEntryTypeEvent,
		Message:   "System started.",
		Severity:  gen.LogEntryEventSeverityOK,
	}
}
