package truenas

// VM management writes and the choice reads behind them (design §4, D37).
// Every write goes through callWrite (allowlist in write.go). Payloads are
// typed structs with optional pointer fields: "not given" must differ from
// false, 0 and "". There is NO field for command_line_args, here or in any
// payload: it is passed to QEMU as is, so a chat client must never set it.
// The display password is input only: nothing here logs or returns it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// VMSettings is the part of a VM a client may set (vm.create, vm.update).
// A nil field is not sent.
type VMSettings struct {
	Name            *string         `json:"name,omitempty"`
	Description     *string         `json:"description,omitempty"`
	Autostart       *bool           `json:"autostart,omitempty"`
	VCPUs           *int            `json:"vcpus,omitempty"`
	Cores           *int            `json:"cores,omitempty"`
	Threads         *int            `json:"threads,omitempty"`
	Memory          *int64          `json:"memory,omitempty"`     // MiB
	MinMemory       json.RawMessage `json:"min_memory,omitempty"` // a number, or null to clear it
	CPUMode         *string         `json:"cpu_mode,omitempty"`
	CPUModel        *string         `json:"cpu_model,omitempty"`
	Bootloader      *string         `json:"bootloader,omitempty"`
	SecureBoot      *bool           `json:"enable_secure_boot,omitempty"` // vm.create only; VMUpdate drops it
	TPM             *bool           `json:"trusted_platform_module,omitempty"`
	HyperV          *bool           `json:"hyperv_enlightenments,omitempty"`
	EnsureDisplay   *bool           `json:"ensure_display_device,omitempty"`
	Time            *string         `json:"time,omitempty"`
	ShutdownTimeout *int            `json:"shutdown_timeout,omitempty"`
}

// VMUSB is the usb object of a USB device.
type VMUSB struct {
	VendorID  string `json:"vendor_id"`
	ProductID string `json:"product_id"`
}

// VMDeviceAttrs is the attributes object of vm.device.create/update. DType
// is always sent; the rest only when set. Its String hides everything
// (the display password lives here).
type VMDeviceAttrs struct {
	DType          string  `json:"dtype"`
	Path           *string `json:"path,omitempty"`
	Type           *string `json:"type,omitempty"` // bus, NIC model or display protocol
	Exists         *bool   `json:"exists,omitempty"`
	Boot           *bool   `json:"boot,omitempty"`
	Size           *int64  `json:"size,omitempty"` // RAW, bytes
	LogicalSector  *int64  `json:"logical_sectorsize,omitempty"`
	PhysicalSector *int64  `json:"physical_sectorsize,omitempty"`
	IOType         *string `json:"iotype,omitempty"`
	CreateZvol     *bool   `json:"create_zvol,omitempty"`
	ZvolName       *string `json:"zvol_name,omitempty"`
	ZvolVolsize    *int64  `json:"zvol_volsize,omitempty"` // bytes
	NICAttach      *string `json:"nic_attach,omitempty"`
	MAC            *string `json:"mac,omitempty"`
	TrustRxFilters *bool   `json:"trust_guest_rx_filters,omitempty"`
	Resolution     *string `json:"resolution,omitempty"`
	Port           *int64  `json:"port,omitempty"`
	WebPort        *int64  `json:"web_port,omitempty"`
	Bind           *string `json:"bind,omitempty"`
	Wait           *bool   `json:"wait,omitempty"`
	Password       *string `json:"password,omitempty"`
	Web            *bool   `json:"web,omitempty"`
	PPTDev         *string `json:"pptdev,omitempty"`
	USB            *VMUSB  `json:"usb,omitempty"`
	Controller     *string `json:"controller_type,omitempty"`
	Device         *string `json:"device,omitempty"`
}

// String and GoString keep the attributes out of any log line or %v.
func (VMDeviceAttrs) String() string   { return "device attributes (hidden)" }
func (VMDeviceAttrs) GoString() string { return "device attributes (hidden)" }

// ErrVMWrite wraps a refusal made before any call.
var ErrVMWrite = errors.New("truenas: vm write refused")

// VMPower runs vm.start, vm.poweroff, vm.suspend or vm.resume, which answer
// directly. start never asks for memory overcommit.
func (c *Client) VMPower(ctx context.Context, action string, id int64) error {
	switch action {
	case "start":
		return c.callWrite(ctx, "vm.start", []any{id, map[string]any{"overcommit": false}}, nil)
	case "poweroff":
		return c.callWrite(ctx, "vm.poweroff", []any{id}, nil)
	case "suspend":
		return c.callWrite(ctx, "vm.suspend", []any{id}, nil)
	case "resume":
		return c.callWrite(ctx, "vm.resume", []any{id}, nil)
	}
	return fmt.Errorf("%w: power action %q", ErrWriteRefused, action)
}

// vmJobMethods maps a job action to its method.
var vmJobMethods = map[string]string{"stop": "vm.stop", "restart": "vm.restart"}

// VMJob starts vm.stop (a clean shutdown request, never forced) or vm.restart
// and returns the job id.
func (c *Client) VMJob(ctx context.Context, action string, id int64) (jobID int64, err error) {
	switch action {
	case "stop":
		err = c.callWrite(ctx, "vm.stop", []any{id, map[string]any{"force": false, "force_after_timeout": false}}, &jobID)
	case "restart":
		err = c.callWrite(ctx, "vm.restart", []any{id}, &jobID)
	default:
		err = fmt.Errorf("%w: job action %q", ErrWriteRefused, action)
	}
	return
}

// FindVMJob finds the job of a stop or restart whose answer was lost.
func (c *Client) FindVMJob(ctx context.Context, action string, id int64, since time.Time, poll time.Duration) (Job, error) {
	m, ok := vmJobMethods[action]
	if !ok {
		return Job{}, fmt.Errorf("%w: job action %q", ErrWriteRefused, action)
	}
	return c.FindJobBy(ctx, m, id, since, poll)
}

// VMCreate runs vm.create and returns the new VM's id.
func (c *Client) VMCreate(ctx context.Context, s VMSettings) (int64, error) {
	var out struct {
		ID int64 `json:"id"`
	}
	err := c.callWrite(ctx, "vm.create", []any{s}, &out)
	return out.ID, err
}

// VMUpdate runs vm.update(id, partial). Secure boot cannot change after
// creation (the middleware refuses it), so it is never sent.
func (c *Client) VMUpdate(ctx context.Context, id int64, s VMSettings) error {
	s.SecureBoot = nil
	return c.callWrite(ctx, "vm.update", []any{id, s}, nil)
}

// VMClone runs vm.clone(id, name). It answers true, not the new VM.
func (c *Client) VMClone(ctx context.Context, id int64, name string) error {
	return c.callWrite(ctx, "vm.clone", []any{id, name}, nil)
}

// VMDelete runs vm.delete(id, {zvols}). force is never sent.
func (c *Client) VMDelete(ctx context.Context, id int64, zvols bool) error {
	return c.callWrite(ctx, "vm.delete", []any{id, map[string]any{"zvols": zvols}}, nil)
}

// VMDeviceCreate runs vm.device.create and returns the device id.
func (c *Client) VMDeviceCreate(ctx context.Context, vmID int64, order *int, a VMDeviceAttrs) (int64, error) {
	body := map[string]any{"vm": vmID, "attributes": a}
	if order != nil {
		body["order"] = *order
	}
	var out struct {
		ID int64 `json:"id"`
	}
	err := c.callWrite(ctx, "vm.device.create", []any{body}, &out)
	return out.ID, err
}

// VMDeviceUpdate runs vm.device.update(id, {attributes: partial, order?});
// TrueNAS merges the given attributes into the old ones.
func (c *Client) VMDeviceUpdate(ctx context.Context, id int64, a VMDeviceAttrs, order *int) error {
	body := map[string]any{"attributes": a}
	if order != nil {
		body["order"] = *order
	}
	return c.callWrite(ctx, "vm.device.update", []any{id, body}, nil)
}

// VMDeviceDelete runs vm.device.delete(id, {raw_file, zvol}); the storage
// flags are true only when the owner asked to destroy it. force is never sent.
func (c *Client) VMDeviceDelete(ctx context.Context, id int64, rawFile, zvol bool) error {
	return c.callWrite(ctx, "vm.device.delete", []any{id, map[string]any{"raw_file": rawFile, "zvol": zvol}}, nil)
}

// VMConvert starts the job vm.device.convert({source, destination}).
func (c *Client) VMConvert(ctx context.Context, source, destination string) (int64, error) {
	var id int64
	err := c.callWrite(ctx, "vm.device.convert", []any{map[string]any{"source": source, "destination": destination}}, &id)
	return id, err
}

// FindConvertJob finds a convert whose answer was lost (first argument is the
// argument object, so it is matched on its source).
func (c *Client) FindConvertJob(ctx context.Context, source string, since time.Time, poll time.Duration) (Job, error) {
	const method = "vm.device.convert"
	return c.pollJob(ctx, poll, []any{[]any{"method", "=", method}}, Job{State: "RUNNING"}, func(j Job) bool {
		if j.Method != method || len(j.Arguments) == 0 || j.TimeStarted == nil || j.TimeStarted.Before(since.Add(-time.Second)) {
			return false
		}
		var a struct {
			Source string `json:"source"`
		}
		return json.Unmarshal(j.Arguments[0], &a) == nil && a.Source == source
	})
}

// IsNoMemory reports an ENOMEM (errno 12) answer, vm.start's "not enough free
// memory".
func IsNoMemory(err error) bool {
	var rpc *RPCError
	if !errors.As(err, &rpc) {
		return false
	}
	return rpc.errname() == "ENOMEM" || strings.Contains(rpc.Message, "ENOMEM")
}

// IsValidation reports an EINVAL answer: the request was wrong, and the
// message says how.
func IsValidation(err error) bool {
	var rpc *RPCError
	if !errors.As(err, &rpc) {
		return false
	}
	return rpc.errname() == "EINVAL" || strings.Contains(rpc.Message, "EINVAL")
}

func (e *RPCError) errname() string {
	var d struct {
		Errname string `json:"errname"`
	}
	_ = json.Unmarshal(e.Data, &d)
	return d.Errname
}

// RPCMessage is the TrueNAS message of an RPC error (no trace, no data),
// with every non-empty secret replaced by "[hidden]". ok is false when err is
// not an RPC error.
func RPCMessage(err error, secrets ...string) (string, bool) {
	var rpc *RPCError
	if !errors.As(err, &rpc) {
		return "", false
	}
	m := rpc.Message
	for _, s := range secrets {
		if s != "" {
			m = strings.ReplaceAll(m, s, "[hidden]")
		}
	}
	return m, true
}

// PCIChoice is one device of vm.device.passthrough_device_choices.
type PCIChoice struct {
	ID             string
	Description    string
	Class          string
	ControllerType string
	Available      bool
	Critical       bool
	Reason         string // TrueNAS's error text for a device that cannot be used
	Group          int
	GroupAddresses []string
}

// USBChoice is one device of vm.device.usb_passthrough_choices (no serial).
type USBChoice struct {
	ID, Vendor, Product, VendorID, ProductID string
	Available                                bool
}

// VMChoices are the valid values the manage tools offer (get_vm_options).
type VMChoices struct {
	NICAttach, Bind, Disks, CPUModels, Resolutions []string
	PCI                                            []PCIChoice
	USB                                            []USBChoice
	IOMMU                                          bool
}

// choiceKeys turns a choices answer (a map keyed by name, or a list) into a
// sorted list of names.
func choiceKeys(raw json.RawMessage) []string {
	out := []string{}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) == nil {
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	var l []string
	if json.Unmarshal(raw, &l) == nil {
		out = append(out, l...)
		sort.Strings(out)
	}
	return out
}

func decodePCI(raw json.RawMessage) []PCIChoice {
	var m map[string]struct {
		Capability struct {
			Class string `json:"class"`
		} `json:"capability"`
		Controller string `json:"controller_type"`
		Group      struct {
			Number    int      `json:"number"`
			Addresses []string `json:"addresses"`
		} `json:"iommu_group"`
		Available   bool            `json:"available"`
		Critical    bool            `json:"critical"`
		Error       json.RawMessage `json:"error"`
		Description string          `json:"description"`
	}
	_ = json.Unmarshal(raw, &m)
	out := []PCIChoice{}
	for id, d := range m {
		c := PCIChoice{ID: id, Description: d.Description, Class: d.Capability.Class, ControllerType: d.Controller, Available: d.Available,
			Critical: d.Critical, Group: d.Group.Number, GroupAddresses: d.Group.Addresses}
		var e string
		if json.Unmarshal(d.Error, &e) == nil {
			c.Reason = e
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func decodeUSB(raw json.RawMessage) []USBChoice {
	var m map[string]struct {
		Capability struct {
			Product, Vendor     string
			ProductID, VendorID string `json:"-"`
		} `json:"capability"`
		Available bool `json:"available"`
	}
	var ids map[string]struct {
		Capability struct {
			ProductID string `json:"product_id"`
			VendorID  string `json:"vendor_id"`
		} `json:"capability"`
	}
	_ = json.Unmarshal(raw, &m)
	_ = json.Unmarshal(raw, &ids)
	out := []USBChoice{}
	for id, d := range m {
		out = append(out, USBChoice{ID: id, Vendor: d.Capability.Vendor, Product: d.Capability.Product,
			VendorID: ids[id].Capability.VendorID, ProductID: ids[id].Capability.ProductID, Available: d.Available})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// VMChoices reads the choice lists (VM_DEVICE_READ and VM_READ). The
// passthrough lists keep only what the tools show: no serials.
func (c *Client) VMChoices(ctx context.Context) (VMChoices, error) {
	var r struct{ nic, bind, disk, pci, usb, cpu, res, iommu json.RawMessage }
	for _, q := range []struct {
		method string
		out    *json.RawMessage
	}{
		{"vm.device.nic_attach_choices", &r.nic}, {"vm.device.bind_choices", &r.bind}, {"vm.device.disk_choices", &r.disk},
		{"vm.device.passthrough_device_choices", &r.pci}, {"vm.device.usb_passthrough_choices", &r.usb},
		{"vm.cpu_model_choices", &r.cpu}, {"vm.resolution_choices", &r.res}, {"vm.device.iommu_enabled", &r.iommu},
	} {
		if err := c.query(ctx, q.method, []any{}, q.out); err != nil {
			return VMChoices{}, err
		}
	}
	out := VMChoices{NICAttach: choiceKeys(r.nic), Bind: choiceKeys(r.bind), Disks: choiceKeys(r.disk), PCI: decodePCI(r.pci),
		USB: decodeUSB(r.usb), CPUModels: choiceKeys(r.cpu), Resolutions: choiceKeys(r.res)}
	_ = json.Unmarshal(r.iommu, &out.IOMMU)
	return out, nil
}

// ZvolSizes reads the size in bytes of every zvol (pool.dataset.query, type
// VOLUME), keyed by dataset name. Best effort: the caller may go without.
func (c *Client) ZvolSizes(ctx context.Context) (map[string]int64, error) {
	var rows []struct {
		ID      string          `json:"id"`
		Volsize json.RawMessage `json:"volsize"`
	}
	if err := c.query(ctx, "pool.dataset.query", []any{[]any{[]any{"type", "=", "VOLUME"}}, map[string]any{"select": []string{"id", "volsize"}}}, &rows); err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, r := range rows {
		var n struct {
			Parsed json.Number `json:"parsed"`
		}
		var f json.Number
		if json.Unmarshal(r.Volsize, &n) == nil {
			if v, err := n.Parsed.Int64(); err == nil {
				out[r.ID] = v
				continue
			}
		}
		if json.Unmarshal(r.Volsize, &f) == nil {
			if v, err := f.Int64(); err == nil {
				out[r.ID] = v
			}
		}
	}
	return out, nil
}
