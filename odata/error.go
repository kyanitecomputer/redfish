package odata

// Standard Redfish base message identifiers used for protocol-level failures,
// each named after its message. The full message registry (DSP8011) can be
// layered on later; these cover the errors the server itself raises.
const (
	MsgGeneralError         = "Base.1.0.GeneralError"
	MsgResourceMissingAtURI = "Base.1.0.ResourceMissingAtURI"
	MsgActionNotSupported   = "Base.1.0.ActionNotSupported"
	MsgPreconditionFailed   = "Base.1.0.PreconditionFailed"
	MsgMalformedJSON        = "Base.1.0.MalformedJSON"
	MsgInternalError        = "Base.1.0.InternalError"
	MsgPropertyNotWritable  = "Base.1.0.PropertyNotWritable"
	MsgPropertyUnknown      = "Base.1.0.PropertyUnknown"

	MsgActionParameterMissing          = "Base.1.0.ActionParameterMissing"
	MsgActionParameterNotSupported     = "Base.1.0.ActionParameterNotSupported"
	MsgActionParameterValueFormatError = "Base.1.0.ActionParameterValueFormatError"
	MsgServiceTemporarilyUnavailable   = "Base.1.0.ServiceTemporarilyUnavailable"
	MsgUnrecognizedRequestBody         = "Base.1.0.UnrecognizedRequestBody"

	MsgNoValidSession                = "Base.1.0.NoValidSession"
	MsgPasswordChangeRequired        = "Base.1.0.PasswordChangeRequired"
	MsgInsufficientPrivilege         = "Base.1.0.InsufficientPrivilege"
	MsgCreateLimitReachedForResource = "Base.1.0.CreateLimitReachedForResource"
	MsgResourceAlreadyExists         = "Base.1.0.ResourceAlreadyExists"
	MsgResourceInStandby             = "Base.1.0.ResourceInStandby"
	MsgResourceCannotBeDeleted       = "Base.1.0.ResourceCannotBeDeleted"
	MsgPropertyMissing               = "Base.1.0.PropertyMissing"
	MsgPropertyValueTypeError        = "Base.1.0.PropertyValueTypeError"
	MsgPropertyValueFormatError      = "Base.1.0.PropertyValueFormatError"
	MsgPropertyValueNotInList        = "Base.1.0.PropertyValueNotInList"
)

// ExtendedInfo is one entry of the @Message.ExtendedInfo array.
type ExtendedInfo struct {
	MessageID  string
	Message    string
	Severity   string
	Resolution string
}

// Error is the body of a Redfish error response.
type Error struct {
	Code         string
	Message      string
	ExtendedInfo []ExtendedInfo
}

// Bytes encodes the error as a Redfish error response body:
// {"error": {"code": ..., "message": ..., "@Message.ExtendedInfo": [...]}}.
func (e Error) Bytes() []byte {
	inner := NewBuilder()
	inner.String("code", e.Code)
	inner.String("message", e.Message)
	if len(e.ExtendedInfo) > 0 {
		inner.RawArray("@Message.ExtendedInfo", extendedInfoItems(e.ExtendedInfo))
	}
	outer := NewBuilder()
	outer.Raw("error", inner.Bytes())
	return outer.Bytes()
}

func extendedInfoItems(infos []ExtendedInfo) [][]byte {
	items := make([][]byte, len(infos))
	for i, ei := range infos {
		m := NewBuilder()
		m.String("@odata.type", "#Message.v1_1_2.Message")
		m.OptString("MessageId", ei.MessageID)
		m.OptString("Message", ei.Message)
		m.OptString("MessageSeverity", ei.Severity)
		m.OptString("Resolution", ei.Resolution)
		items[i] = m.Bytes()
	}
	return items
}

// WithExtendedInfo returns body, a JSON object, with infos as its
// @Message.ExtendedInfo, for a response that succeeded but has something to
// tell.
func WithExtendedInfo(body []byte, infos ...ExtendedInfo) []byte {
	b := NewBuilder()
	b.RawArray("@Message.ExtendedInfo", extendedInfoItems(infos))
	extra := b.Bytes() // {"@Message.ExtendedInfo":[...]}
	if len(infos) == 0 || len(body) < 2 || body[len(body)-1] != '}' {
		return body
	}
	out := make([]byte, 0, len(body)+len(extra))
	out = append(out, body[:len(body)-1]...)
	if len(body) > 2 {
		out = append(out, ',')
	}
	out = append(out, extra[1:]...)
	return out
}
