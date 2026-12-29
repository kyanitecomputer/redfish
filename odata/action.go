package odata

import (
	"maps"
	"slices"
)

// ActionTarget is the value of a Redfish action member: the POST target URI, an
// optional @Redfish.ActionInfo reference and the values the service accepts. A resource advertises an action by
// setting the corresponding field on its generated Actions struct.
type ActionTarget struct {
	Target     string // POST URI, e.g. "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset"
	ActionInfo string // optional ActionInfo resource @odata.id

	// AllowableValues holds the supported values of a parameter, by its name,
	// e.g. "ResetType". Clients take a value that is not listed as unsupported.
	AllowableValues map[string][]string
}

// Bytes encodes the action target object:
// {"target": ..., "@Redfish.ActionInfo": ..., "<parameter>@Redfish.AllowableValues": [...]}.
func (a ActionTarget) Bytes() []byte {
	b := NewBuilder()
	b.String("target", a.Target)
	b.OptString("@Redfish.ActionInfo", a.ActionInfo)
	for _, name := range slices.Sorted(maps.Keys(a.AllowableValues)) {
		b.StrArray(name+"@Redfish.AllowableValues", a.AllowableValues[name])
	}
	return b.Bytes()
}
