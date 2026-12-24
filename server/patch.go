package server

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"src.kyanite.computer/redfish/odata"
)

// Limits of what a PATCH of properties that cannot be updated gets back, which
// any account may send for its own resource.
const (
	maxPatchMessages = 32
	maxPatchName     = 64 // bytes of a name, longer than any in the schemas
)

// CheckPatch looks in body, the JSON object of a PATCH request, for properties
// that the service cannot update: those not in writable, and those with the
// value null, which the generated patch types drop. If there is nothing else in
// it, err is the 400 that names them, as DSP0266 requires (7.6, PATCH).
// Otherwise ignored has a message for each, for [WritePatched] and
// [WritePatchErr]. After the first 32 there is only one more, with the number
// of the rest. A property in readOnly is reported as such, any other as
// unknown. OData annotations are not reported.
func CheckPatch(body []byte, writable, readOnly []string) (ignored []odata.ExtendedInfo, err error) {
	bad, more := 0, 0
	updates := false
	err = eachProperty(body, func(name string, null bool) {
		var e *Error
		switch {
		case strings.Contains(name, "@"):
			return
		case slices.Contains(writable, name):
			if !null {
				updates = true
				return
			}
			e = nullProperty(name)
		case slices.Contains(readOnly, name):
			e = NotWritable(name)
		default:
			e = unknownProperty(shorten(name))
		}
		if bad++; bad > maxPatchMessages {
			more++
			return
		}
		ignored = append(ignored, e.info()...)
	})
	if err != nil {
		return nil, &Error{Status: http.StatusBadRequest, MessageID: odata.MsgMalformedJSON, Message: "The request body was not valid JSON."}
	}
	if more > 0 {
		e := &Error{Status: http.StatusBadRequest, MessageID: odata.MsgGeneralError, Message: "Properties that cannot be updated and are not listed: " + strconv.Itoa(more) + "."}
		ignored = append(ignored, e.info()...)
	}
	if updates || len(ignored) == 0 {
		return ignored, nil
	}
	return nil, &Error{Status: http.StatusBadRequest, MessageID: ignored[0].MessageID, Message: ignored[0].Message, Info: ignored}
}

func unknownProperty(name string) *Error {
	return &Error{
		Status:    http.StatusBadRequest,
		MessageID: odata.MsgPropertyUnknown,
		Message:   "The property " + name + " is not in the list of valid properties for the resource.",
	}
}

func nullProperty(name string) *Error {
	return &Error{
		Status:    http.StatusBadRequest,
		MessageID: odata.MsgPropertyValueTypeError,
		Message:   "The value null for the property " + name + " is not a type that the property can accept.",
	}
}

func shorten(name string) string {
	if len(name) <= maxPatchName {
		return name
	}
	n := maxPatchName
	for !utf8.RuneStart(name[n]) {
		n--
	}
	return name[:n] + "..."
}

// eachProperty calls f for each property of a JSON object, not for those in
// its values.
func eachProperty(object []byte, f func(name string, null bool)) error {
	dec := jsontext.NewDecoder(bytes.NewReader(object))
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		name := tok.String()
		null := dec.PeekKind() == 'n'
		if err := dec.SkipValue(); err != nil {
			return err
		}
		f(name, null)
	}
	return nil
}

// WritePatched writes r as the response to a PATCH, with a message for every
// property that was ignored. The ETag is that of r without the messages, which
// is what the next GET returns.
func WritePatched(w http.ResponseWriter, r Resource, ignored []odata.ExtendedInfo) {
	body := r.Bytes()
	writeJSONTag(w, http.StatusOK, odata.WithExtendedInfo(body, ignored...), etag(body))
}

// WritePatchErr writes err, with which the provider refused a PATCH, as
// [WriteErr] does. A 400 also gets the messages of CheckPatch, as nothing in
// the request was updated then.
func WritePatchErr(w http.ResponseWriter, err error, ignored []odata.ExtendedInfo) {
	if e, ok := errors.AsType[*Error](err); ok && e.Status == http.StatusBadRequest && len(ignored) > 0 {
		all := *e // providers may share one error between requests
		all.Info = slices.Concat(e.info(), ignored)
		err = &all
	}
	WriteErr(w, err)
}
