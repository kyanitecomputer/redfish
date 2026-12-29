package gen

import (
	"fmt"
	"slices"
	"strings"

	"src.kyanite.computer/redfish/internal/csdl"
)

// Build resolves the named target type references against the bundle and
// produces a Model ready for emission. Targets are unversioned references such
// as "ServiceRoot.ServiceRoot" or "ChassisCollection.ChassisCollection".
func Build(b *csdl.Bundle, pkg string, targets []string) (*Model, error) {
	r := &resolver{
		b:           b,
		model:       &Model{Package: pkg},
		complexSeen: map[string]bool{},
		enumSeen:    map[string]bool{},
		names:       map[string]string{},
	}
	for _, t := range targets {
		if err := r.resource(t); err != nil {
			return nil, fmt.Errorf("gen: target %s: %w", t, err)
		}
		if r.err != nil {
			return nil, fmt.Errorf("gen: target %s: %w", t, r.err)
		}
	}
	slices.SortFunc(r.model.Complexes, func(a, b *Complex) int { return strings.Compare(a.GoName, b.GoName) })
	slices.SortFunc(r.model.Enums, func(a, b *Enum) int { return strings.Compare(a.GoName, b.GoName) })
	r.model.MetadataXML, r.model.ODataDoc = buildMetadata(b, r.model)
	return r.model, nil
}

type resolver struct {
	b           *csdl.Bundle
	model       *Model
	complexSeen map[string]bool
	enumSeen    map[string]bool
	names       map[string]string // Go name of each type -> its unversioned CSDL name
	err         error             // the first Go name two types share
}

// claim records that the CSDL type qualified is generated as the Go type
// gn, and fails the build when another type already has that name.
func (r *resolver) claim(gn, qualified string) {
	if q, ok := r.names[gn]; ok && q != qualified && r.err == nil {
		r.err = fmt.Errorf("%s and %s are both generated as %s", q, qualified, gn)
	}
	r.names[gn] = qualified
}

// baseNamespace strips a versioned suffix: "ServiceRoot.v1_21_0" -> "ServiceRoot".
func baseNamespace(ns string) string { return csdl.BaseNamespace(ns) }

// goName builds an exported Go identifier for a nested type from its base
// namespace and local name: ("ServiceRoot", "Links") -> "ServiceRootLinks".
// A name that starts with the namespace is not prefixed again:
// ("Task", "TaskState") -> "TaskState", ("Message", "Message") -> "Message".
func goName(baseNS, name string) string {
	prefix := strings.ReplaceAll(baseNS, ".", "")
	if strings.HasPrefix(name, prefix) {
		return ident(name)
	}
	return ident(prefix + name)
}

// goName is goName, except that a name that starts with the namespace keeps
// the prefix when the namespace also defines the rest of the name, which
// gets the short form: OutboundConnection has both RetryPolicyType and
// OutboundConnectionRetryPolicyType.
func (r *resolver) goName(baseNS, name string) string {
	prefix := strings.ReplaceAll(baseNS, ".", "")
	if rest, ok := strings.CutPrefix(name, prefix); ok && rest != "" && r.defines(baseNS, rest) {
		return ident(prefix + name)
	}
	return goName(baseNS, name)
}

// defines reports whether a namespace of baseNS defines a type named name.
func (r *resolver) defines(baseNS, name string) bool {
	return r.b.Defines(baseNS, name)
}

// ident sanitizes a string into an exported Go identifier.
func ident(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			if i == 0 {
				b.WriteByte('_')
			}
			b.WriteRune(r)
		default:
			// drop separators
		}
	}
	out := b.String()
	if out == "" {
		return "_"
	}
	return strings.ToUpper(out[:1]) + out[1:]
}

func (r *resolver) resource(typeRef string) error {
	leafNS, et, ok := r.b.LatestEntity(typeRef)
	if !ok {
		return fmt.Errorf("cannot resolve entity %q", typeRef)
	}
	chain := r.entityChain(et)
	baseNS := baseNamespace(leafNS)
	r.claim(et.Name, baseNS+"."+et.Name)

	res := &Resource{
		GoName:      et.Name,
		ODataType:   "#" + leafNS + "." + et.Name,
		ContextFrag: baseNS + "." + et.Name,
		URIs:        chainURIs(chain),
		Description: chainDescription(chain),
	}

	if isCollectionChain(chain) {
		res.IsCollection = true
		res.MemberGoName, res.ExpandMembers = collectionMember(chain)
		r.model.Resources = append(r.model.Resources, res)
		return nil
	}

	res.Fields = r.flattenEntityFields(chain)
	res.Patchable = chainUpdatable(chain)
	res.Actions = r.boundActions(baseNS)
	r.model.Resources = append(r.model.Resources, res)
	return nil
}

// boundActions converts the CSDL actions bound to the resource base namespace
// into the model's Action form, resolving each action's input parameters. The
// binding (first) parameter is skipped, as are parameters actionParam does not
// support.
func (r *resolver) boundActions(base string) []Action {
	var out []Action
	for _, a := range r.b.BoundActions(base) {
		act := Action{
			GoName:      ident(a.Name),
			WireName:    "#" + base + "." + a.Name,
			Segment:     base + "." + a.Name,
			Description: csdl.Annotations(a.Annotations).Description(),
		}
		for _, p := range a.Parameters[1:] { // [0] is the binding parameter
			if f, ok := r.actionParam(p); ok {
				act.Params = append(act.Params, f)
			}
		}
		out = append(out, act)
	}
	return out
}

// actionParam maps an action parameter to a field. Scalars, enums, string and
// enum arrays, and arrays of resource references are supported; complex
// parameters are skipped.
func (r *resolver) actionParam(p csdl.Parameter) (Field, bool) {
	inner, isColl := csdl.StripCollection(p.Type)
	if _, _, ok := r.b.LatestComplex(inner); ok {
		return Field{}, false
	}
	if isColl {
		if _, _, ok := r.b.ResolveEntity(inner); ok {
			return Field{GoName: ident(p.Name), JSONName: p.Name, GoType: "[]odata.Link", Kind: KindNavSlice}, true
		}
		f, ok := r.scalarField(p.Name, p.Type, false)
		return f, ok && (f.Kind == KindStringSlice || f.Kind == KindEnumSlice)
	}
	f, ok := r.scalarField(p.Name, p.Type, false)
	return f, ok && f.scalarKind()
}

// chainUpdatable reports whether any type in the chain is marked updatable.
func chainUpdatable(chain []*csdl.EntityType) bool {
	for _, et := range chain {
		if csdl.Annotations(et.Annotations).Updatable() {
			return true
		}
	}
	return false
}

// entityChain returns the BaseType chain leaf-first. A cycle ends it.
func (r *resolver) entityChain(leaf *csdl.EntityType) []*csdl.EntityType {
	var chain []*csdl.EntityType
	cur := leaf
	for cur != nil && !slices.Contains(chain, cur) {
		chain = append(chain, cur)
		if cur.BaseType == "" {
			break
		}
		_, base, ok := r.b.ResolveEntity(cur.BaseType)
		if !ok {
			break
		}
		cur = base
	}
	return chain
}

func isCollectionChain(chain []*csdl.EntityType) bool {
	for _, et := range chain {
		if et.Name == "ResourceCollection" {
			return true
		}
	}
	return false
}

// collectionMember returns the member type name and whether the Members nav is
// OData.AutoExpand (members inlined) rather than AutoExpandReferences (links).
func collectionMember(chain []*csdl.EntityType) (name string, autoExpand bool) {
	for _, et := range chain {
		for _, np := range et.NavProps {
			if np.Name == "Members" {
				inner, _ := csdl.StripCollection(np.Type)
				_, name = csdl.SplitQualified(inner)
				autoExpand = csdl.Annotations(np.Annotations).Has("OData.AutoExpand")
				return name, autoExpand
			}
		}
	}
	return "", false
}

// chainURIs returns the Redfish.Uris of the first type in the chain that has
// them.
func chainURIs(chain []*csdl.EntityType) []string {
	for _, et := range chain {
		if u := csdl.Annotations(et.Annotations).Strings("Redfish.Uris"); len(u) > 0 {
			return u
		}
	}
	return nil
}

func chainDescription(chain []*csdl.EntityType) string {
	for _, et := range chain {
		if d := csdl.Annotations(et.Annotations).Description(); d != "" {
			return d
		}
	}
	return ""
}

// flattenEntityFields collects structural and navigation properties across the
// inheritance chain (root-first so derived types override), de-duplicated by
// wire name.
func (r *resolver) flattenEntityFields(chain []*csdl.EntityType) []Field {
	var props []csdl.Property
	var navs []csdl.NavigationProperty
	for _, et := range slices.Backward(chain) {
		props = append(props, et.Properties...)
		navs = append(navs, et.NavProps...)
	}
	return r.buildFields(props, navs)
}

func (r *resolver) buildFields(props []csdl.Property, navs []csdl.NavigationProperty) []Field {
	var fields []Field
	seen := map[string]int{}
	add := func(f Field, ok bool) {
		if !ok {
			return
		}
		if idx, dup := seen[f.JSONName]; dup {
			fields[idx] = f
			return
		}
		seen[f.JSONName] = len(fields)
		fields = append(fields, f)
	}
	for _, p := range props {
		anns := csdl.Annotations(p.Annotations)
		if anns.Has("Redfish.ExcerptCopyOnly") {
			continue // only in the excerpts of the resource
		}
		f, ok := r.scalarField(p.Name, p.Type, anns.Has("Redfish.Required"))
		perm := anns.EnumMember("OData.Permissions")
		f.Writable = strings.HasSuffix(perm, "/ReadWrite") || strings.HasSuffix(perm, "/Write")
		f.WriteOnly = strings.HasSuffix(perm, "/Write") || strings.HasSuffix(perm, "/None")
		f.RequiredOnCreate = anns.Has("Redfish.RequiredOnCreate")
		add(f, ok)
	}
	for _, n := range navs {
		add(r.navField(n))
	}
	return fields
}

func (r *resolver) navField(n csdl.NavigationProperty) (Field, bool) {
	inner, isColl := csdl.StripCollection(n.Type)
	anns := csdl.Annotations(n.Annotations)
	f := Field{
		GoName:   ident(n.Name),
		JSONName: n.Name,
		Required: anns.Has("Redfish.Required"),
	}
	if anns.Has("Redfish.ExcerptCopy") {
		gn, ok := r.excerpt(inner, anns.String("Redfish.ExcerptCopy"))
		f.Kind, f.GoType = KindComplex, "*"+gn
		if isColl {
			f.GoType = "[]" + gn
		}
		return f, ok
	}
	if isColl {
		f.Kind = KindNavSlice
		f.GoType = "[]odata.Link"
	} else {
		f.Kind = KindNavSingle
		f.GoType = "odata.Link"
	}
	return f, true
}

// excerpt generates the type of a copy that another resource holds of the
// entity typeRef: its properties for the excerpt kind, such as "Fan", which is
// empty for the plain excerpt. ("Sensor.Sensor", "Fan") -> "SensorFanExcerpt".
func (r *resolver) excerpt(typeRef, kind string) (string, bool) {
	ns, et, ok := r.b.LatestEntity(typeRef)
	if !ok {
		return "", false
	}
	gn := ident(et.Name + kind + "Excerpt")
	r.claim(gn, baseNamespace(ns)+"."+et.Name+" excerpt "+kind)
	if r.complexSeen[gn] {
		return gn, true
	}
	r.complexSeen[gn] = true
	var props []csdl.Property
	for _, et := range slices.Backward(r.entityChain(et)) {
		for _, p := range et.Properties {
			if !inExcerpt(p, kind) {
				continue
			}
			p.Annotations = nil // read-only, optional and part of the copy
			props = append(props, p)
		}
	}
	r.model.Complexes = append(r.model.Complexes, &Complex{GoName: gn, Fields: r.buildFields(props, nil)})
	return gn, true
}

// inExcerpt reports whether p is part of the excerpts of the given kind. A
// Redfish.Excerpt without a list of kinds means all of them, and so does
// Redfish.ExcerptCopyOnly on its own.
func inExcerpt(p csdl.Property, kind string) bool {
	anns := csdl.Annotations(p.Annotations)
	if !anns.Has("Redfish.Excerpt") {
		return anns.Has("Redfish.ExcerptCopyOnly")
	}
	kinds := anns.String("Redfish.Excerpt")
	return kinds == "" || slices.Contains(strings.Split(kinds, ","), kind)
}

// scalarField maps a structural property to a Go field, resolving type
// definitions, enums, and complex types as needed.
func (r *resolver) scalarField(name, typeRef string, required bool) (Field, bool) {
	inner, isColl := csdl.StripCollection(typeRef)
	ns, tname := csdl.SplitQualified(inner)

	f := Field{GoName: ident(name), JSONName: name, Required: required}

	if ns == "Edm" {
		kind, base := edmKind(tname)
		if isColl {
			if kind == KindString {
				f.Kind, f.GoType = KindStringSlice, "[]string"
				return f, true
			}
			return Field{}, false // non-string scalar arrays unsupported in this subset
		}
		f.Kind = kind
		f.GoType = goScalarType(kind, base, required)
		return f, true
	}

	if td, ok := r.b.ResolveTypeDef(inner); ok {
		// Type definitions alias an Edm primitive; recurse on the underlying type
		// while preserving this property's name and requiredness.
		return r.scalarField(name, td.UnderlyingType, required)
	}

	if en, ok := r.b.ResolveEnum(inner); ok {
		gn := r.enum(baseNamespace(ns), en)
		if isColl {
			f.Kind, f.GoType = KindEnumSlice, "[]"+gn
			return f, true
		}
		f.Kind, f.GoType = KindEnum, gn
		return f, true
	}

	if cns, ct, ok := r.b.LatestComplex(inner); ok {
		gn := r.complex(cns, ct)
		if isColl {
			f.Kind, f.GoType = KindComplex, "[]"+gn
			// Complex slices are emitted as raw arrays; mark via GoType only.
			return f, true
		}
		f.Kind = KindComplex
		if required {
			f.GoType = gn
		} else {
			f.GoType = "*" + gn
		}
		return f, true
	}

	return Field{}, false // unresolved reference; skipped in this subset
}

func (r *resolver) enum(baseNS string, en *csdl.EnumType) string {
	gn := r.goName(baseNS, en.Name)
	r.claim(gn, baseNS+"."+en.Name)
	if r.enumSeen[gn] {
		return gn
	}
	r.enumSeen[gn] = true
	members := make([]string, len(en.Members))
	for i, m := range en.Members {
		members[i] = m.Name
	}
	r.model.Enums = append(r.model.Enums, &Enum{GoName: gn, Members: members})
	return gn
}

func (r *resolver) complex(ns string, ct *csdl.ComplexType) string {
	gn := r.goName(baseNamespace(ns), ct.Name)
	r.claim(gn, baseNamespace(ns)+"."+ct.Name)
	if r.complexSeen[gn] {
		return gn
	}
	r.complexSeen[gn] = true // mark before recursing to break cycles

	chain := r.complexChain(ct)
	var props []csdl.Property
	var navs []csdl.NavigationProperty
	for _, ct := range slices.Backward(chain) {
		props = append(props, ct.Properties...)
		navs = append(navs, ct.NavProps...)
	}
	fields := r.buildFields(props, navs)
	c := &Complex{GoName: gn, Fields: fields}
	// A resource's "Actions" complex carries its bound actions as typed target
	// fields so the body can advertise the actions the service supports.
	if ct.Name == "Actions" {
		c.Actions = r.boundActions(baseNamespace(ns))
	}
	r.model.Complexes = append(r.model.Complexes, c)
	return gn
}

// complexChain returns the BaseType chain leaf-first. A cycle ends it.
func (r *resolver) complexChain(leaf *csdl.ComplexType) []*csdl.ComplexType {
	var chain []*csdl.ComplexType
	cur := leaf
	for cur != nil && !slices.Contains(chain, cur) {
		chain = append(chain, cur)
		if cur.BaseType == "" {
			break
		}
		_, base, ok := r.b.ResolveComplex(cur.BaseType)
		if !ok {
			break
		}
		cur = base
	}
	return chain
}

func edmKind(t string) (Kind, string) {
	switch t {
	case "Boolean":
		return KindBool, "bool"
	case "Int16", "Int32", "Int64", "Byte", "SByte":
		return KindInt, "int64"
	case "Decimal", "Double", "Single":
		return KindFloat, "float64"
	default: // String, Guid, DateTimeOffset, Duration, Date, TimeOfDay, PrimitiveType
		return KindString, "string"
	}
}

func goScalarType(kind Kind, base string, required bool) string {
	if required || kind == KindString {
		return base
	}
	return "*" + base
}
