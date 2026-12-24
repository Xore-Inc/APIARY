package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Everything a visitor can read as "who is this machine" comes from one private
// file (IDENTITY_FILE), never from this source. testdata/identity.example.json
// shows the format with made-up values; a live installation has its own file.
//
// A protocol whose section is missing or invalid is not started. That is loud
// (an identity_missing event) and safe: a closed port says nothing, while a
// built-in default would be the same on every installation.

type identity struct {
	Docker   *dockerIdentity   `json:"docker"`
	Redis    *redisIdentity    `json:"redis"`
	Postgres *postgresIdentity `json:"postgres"`
	VNC      *vncIdentity      `json:"vnc"`
	Mail     *mailIdentity     `json:"mail"`
	HL7      *hl7Identity      `json:"hl7"`
	Android  *androidIdentity  `json:"android"`
}

// postgresIdentity holds the source lines the server reports in field L of an
// ErrorResponse. They belong to one server version.
type postgresIdentity struct {
	AuthFailed    string `json:"auth_failed_line"`
	EmptyPassword string `json:"empty_password_line"`
	WrongMessage  string `json:"wrong_message_line"`
	Protocol      string `json:"protocol_line"`
	NoUser        string `json:"no_user_line"`
	Layout        string `json:"layout_line"`
}

type vncIdentity struct {
	FailureReason string `json:"failure_reason"`
}

type mailIdentity struct {
	POP3Greeting   string   `json:"pop3_greeting"`
	POP3Capa       []string `json:"pop3_capa"`
	IMAPGreeting   string   `json:"imap_greeting"`
	IMAPCapability string   `json:"imap_capability"`
}

type hl7Identity struct {
	Application string `json:"application"`
	Facility    string `json:"facility"`
}

type androidIdentity struct {
	Banner string        `json:"banner"`
	Prompt string        `json:"prompt"`
	Host   simHost       `json:"host"`
	Files  []simFileSpec `json:"files"`
}

const maxIdentitySize = 8 << 20

var errNoIdentity = errors.New("no identity file configured")

func loadIdentity(path string) (*identity, error) {
	if path == "" {
		return &identity{}, errNoIdentity
	}
	// Opened inside its own directory, so a link in there cannot lead elsewhere.
	dir, name := filepath.Split(filepath.Clean(path))
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return &identity{}, err
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return &identity{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxIdentitySize+1))
	if err != nil {
		return &identity{}, err
	}
	if len(raw) > maxIdentitySize {
		return &identity{}, errors.New("identity file is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	id := &identity{}
	if err := dec.Decode(id); err != nil {
		return &identity{}, fmt.Errorf("identity file: %w", err)
	}
	return id, nil
}

// guarded turns a panic into an error, so a section nobody foresaw only keeps its
// own protocol closed. The text never contains a value.
func guarded(f func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("section cannot be used")
		}
	}()
	return f()
}

// problems lists what keeps a protocol from starting. The texts name the field,
// never its value.
func (id *identity) problems() map[string]string {
	out := map[string]string{}
	need := func(proto string, ok bool, what string) {
		if !ok && out[proto] == "" {
			out[proto] = what
		}
	}
	need("docker", id.Docker != nil, "section docker missing")
	if id.Docker != nil {
		if err := guarded(id.Docker.validate); err != nil {
			out["docker"] = err.Error()
		}
	}
	need("redis", id.Redis != nil, "section redis missing")
	if id.Redis != nil {
		if err := guarded(id.Redis.validate); err != nil {
			out["redis"] = err.Error()
		}
	}
	need("postgres", id.Postgres != nil && id.Postgres.complete(), "section postgres is incomplete")
	need("vnc", id.VNC != nil && id.VNC.FailureReason != "", "vnc.failure_reason missing")
	mail := id.Mail
	need("pop3", mail != nil && mail.POP3Greeting != "" && len(mail.POP3Capa) > 0, "mail.pop3_* missing")
	need("imap", mail != nil && mail.IMAPGreeting != "" && mail.IMAPCapability != "", "mail.imap_* missing")
	need("hl7", id.HL7 != nil && id.HL7.Application != "" && id.HL7.Facility != "", "section hl7 missing")
	need("adb", id.Android != nil && strings.HasPrefix(id.Android.Banner, "device::") && id.Android.Prompt != "", "section android missing")
	return out
}

/* ---------------- ordered JSON objects ----------------
   Whole documents (daemon version, daemon info) are taken from the identity
   file as they are. Clients compare key order too, so it must survive. */

type jsonRaw = json.RawMessage

type orderedObject struct {
	keys   []string
	values map[string]json.RawMessage
}

func (o *orderedObject) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != json.Delim('{') {
		return errors.New("object expected")
	}
	o.keys, o.values = nil, map[string]json.RawMessage{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		o.set(k.(string), v)
	}
	return nil
}

func (o orderedObject) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		name, _ := json.Marshal(k)
		b.Write(name)
		b.WriteByte(':')
		b.Write(o.values[k])
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func (o *orderedObject) set(key string, v any) {
	raw, ok := v.(json.RawMessage)
	if !ok {
		raw = marshalJSON(v)
	}
	if _, exists := o.values[key]; !exists {
		o.keys = append(o.keys, key)
	}
	o.values[key] = raw
}

func (o orderedObject) clone() orderedObject {
	c := orderedObject{keys: append([]string(nil), o.keys...), values: make(map[string]json.RawMessage, len(o.values))}
	for k, v := range o.values {
		c.values[k] = v
	}
	return c
}

func (o orderedObject) str(key string) string {
	var s string
	_ = json.Unmarshal(o.values[key], &s)
	return s
}

// marshalJSON encodes like the Docker daemon does: no HTML escaping.
func marshalJSON(v any) json.RawMessage {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return json.RawMessage("null")
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

// rfc3339 fields in the file are absolute, so uptimes keep growing across a
// restart of the sensor instead of starting over.
type fileTime struct{ time.Time }

func (t *fileTime) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s == "" {
		return nil
	}
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return err
	}
	t.Time = v.UTC()
	return nil
}
