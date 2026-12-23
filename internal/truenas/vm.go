package truenas

// VM reads (design §4, D36). With a write role TrueNAS returns display
// passwords in clear and command_line_args as typed, so the types here have no
// password or serial field: the decode reduces the password to "is one set" and
// command_line_args to "is any set", and the raw JSON never leaves this file.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// VMStatus is a VM's runtime state.
type VMStatus struct {
	State       string `json:"state"` // RUNNING, STOPPED, SUSPENDED, ERROR
	DomainState string `json:"domain_state"`
}

// VMDevice is one device of a VM, reduced to the fields of its type.
type VMDevice struct {
	ID    int64
	Order int
	Type  string // DISK, RAW, CDROM, NIC, DISPLAY, PCI, USB

	Path           string // DISK, RAW, CDROM
	Bus            string // DISK, RAW: type (AHCI, VIRTIO)
	Boot           bool   // RAW
	SizeGiB        int64  // RAW
	LogicalSector  int64  // DISK, RAW
	PhysicalSector int64  // DISK, RAW
	IOType         string // DISK, RAW
	NICType        string // NIC: E1000, VIRTIO
	Attach         string // NIC: attach interface
	MAC            string // NIC
	TrustRxFilters bool   // NIC
	Protocol       string // DISPLAY: SPICE or VNC
	Resolution     string // DISPLAY
	Bind           string // DISPLAY
	Port           int64  // DISPLAY
	WebPort        int64  // DISPLAY
	Web            bool   // DISPLAY
	Wait           bool   // DISPLAY
	PasswordSet    bool   // DISPLAY: never the password itself
	PCI            string // PCI: pptdev
	USBVendor      string // USB
	USBProduct     string // USB
	USBController  string // USB
	USBDevice      string // USB
}

// UnmarshalJSON decodes a device, dropping everything not kept above.
func (d *VMDevice) UnmarshalJSON(b []byte) error {
	var raw struct {
		ID    int64 `json:"id"`
		Order int   `json:"order"`
		Attrs struct {
			DType      string          `json:"dtype"`
			Path       string          `json:"path"`
			Type       string          `json:"type"`
			Boot       bool            `json:"boot"`
			Size       json.Number     `json:"size"`
			Logical    int64           `json:"logical_sectorsize"`
			Physical   int64           `json:"physical_sectorsize"`
			IOType     string          `json:"iotype"`
			NICAttach  string          `json:"nic_attach"`
			MAC        string          `json:"mac"`
			TrustRx    bool            `json:"trust_guest_rx_filters"`
			Resolution string          `json:"resolution"`
			Bind       string          `json:"bind"`
			Port       json.Number     `json:"port"`
			WebPort    json.Number     `json:"web_port"`
			Web        bool            `json:"web"`
			Wait       bool            `json:"wait"`
			Password   json.RawMessage `json:"password"`
			PPTDev     string          `json:"pptdev"`
			USB        *struct {
				Vendor  string `json:"vendor_id"`
				Product string `json:"product_id"`
			} `json:"usb"`
			Controller string `json:"controller_type"`
			Device     string `json:"device"`
		} `json:"attributes"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	a := raw.Attrs
	*d = VMDevice{ID: raw.ID, Order: raw.Order, Type: a.DType, Path: a.Path, Boot: a.Boot,
		LogicalSector: a.Logical, PhysicalSector: a.Physical, IOType: a.IOType, MAC: a.MAC,
		Attach: a.NICAttach, TrustRxFilters: a.TrustRx, Resolution: a.Resolution, Bind: a.Bind,
		Web: a.Web, Wait: a.Wait, PCI: a.PPTDev, USBController: a.Controller, USBDevice: a.Device}
	switch a.DType {
	case "NIC":
		d.NICType = a.Type
	case "DISPLAY":
		d.Protocol = a.Type
	default:
		d.Bus = a.Type
	}
	if n, err := a.Size.Int64(); err == nil {
		d.SizeGiB = n >> 30 // TrueNAS stores the RAW size in bytes
	}
	if n, err := a.Port.Int64(); err == nil {
		d.Port = n
	}
	if n, err := a.WebPort.Int64(); err == nil {
		d.WebPort = n
	}
	if a.USB != nil {
		d.USBVendor, d.USBProduct = a.USB.Vendor, a.USB.Product
	}
	if p := strings.TrimSpace(string(a.Password)); p != "" && p != "null" && p != `""` {
		d.PasswordSet = true
	}
	return nil
}

// VM is one entry of vm.query, reduced to what the tools show.
type VM struct {
	ID                   int64
	Name                 string
	Description          string
	Autostart            bool
	VCPUs, Cores, Thread int
	MemoryMiB            int64
	MinMemoryMiB         int64
	CPUMode, CPUModel    string
	Bootloader           string
	SecureBoot, TPM      bool
	HyperV, EnsureDisp   bool
	Time                 string
	ShutdownTimeout      int
	CustomQEMUArgs       bool // command_line_args is not empty; its text is never kept
	Status               VMStatus
	Devices              []VMDevice
}

// UnmarshalJSON decodes a VM.
func (v *VM) UnmarshalJSON(b []byte) error {
	var raw struct {
		ID              int64       `json:"id"`
		Name            string      `json:"name"`
		Description     string      `json:"description"`
		Autostart       bool        `json:"autostart"`
		VCPUs           int         `json:"vcpus"`
		Cores           int         `json:"cores"`
		Threads         int         `json:"threads"`
		Memory          int64       `json:"memory"`
		MinMemory       *int64      `json:"min_memory"`
		CPUMode         string      `json:"cpu_mode"`
		CPUModel        *string     `json:"cpu_model"`
		Bootloader      string      `json:"bootloader"`
		SecureBoot      bool        `json:"enable_secure_boot"`
		TPM             bool        `json:"trusted_platform_module"`
		HyperV          bool        `json:"hyperv_enlightenments"`
		EnsureDisplay   bool        `json:"ensure_display_device"`
		Time            string      `json:"time"`
		ShutdownTimeout json.Number `json:"shutdown_timeout"`
		Args            *string     `json:"command_line_args"`
		Status          *VMStatus   `json:"status"`
		Devices         []VMDevice  `json:"devices"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*v = VM{ID: raw.ID, Name: raw.Name, Description: raw.Description, Autostart: raw.Autostart,
		VCPUs: raw.VCPUs, Cores: raw.Cores, Thread: raw.Threads, MemoryMiB: raw.Memory,
		CPUMode: raw.CPUMode, Bootloader: raw.Bootloader, SecureBoot: raw.SecureBoot, TPM: raw.TPM,
		HyperV: raw.HyperV, EnsureDisp: raw.EnsureDisplay, Time: raw.Time,
		CustomQEMUArgs: raw.Args != nil && strings.TrimSpace(*raw.Args) != "", Devices: raw.Devices}
	if raw.MinMemory != nil {
		v.MinMemoryMiB = *raw.MinMemory
	}
	if raw.CPUModel != nil {
		v.CPUModel = *raw.CPUModel
	}
	if n, err := raw.ShutdownTimeout.Int64(); err == nil {
		v.ShutdownTimeout = int(n)
	}
	if raw.Status != nil {
		v.Status = *raw.Status
	}
	return nil
}

// VMs runs vm.query (VM_DEVICE_READ). Devices come nested.
func (c *Client) VMs(ctx context.Context) (out []VM, err error) {
	err = c.query(ctx, "vm.query", []any{}, &out)
	return
}

// AvailableVMMemory runs vm.get_available_memory([true]) (VM_READ): bytes.
func (c *Client) AvailableVMMemory(ctx context.Context) (out int64, err error) {
	err = c.query(ctx, "vm.get_available_memory", []any{true}, &out)
	return
}

// Timezone runs system.general.config (SYSTEM_GENERAL_READ) and keeps only
// the timezone name.
func (c *Client) Timezone(ctx context.Context) (string, error) {
	var out struct {
		Timezone string `json:"timezone"`
	}
	err := c.query(ctx, "system.general.config", []any{}, &out)
	return out.Timezone, err
}

// VMLogMax is how much of a VM's log is kept: its newest bytes.
const VMLogMax = 8 << 20

// ErrDownload is a failed log download. Its text never holds the URL: it
// carries a one-time token.
var ErrDownload = errors.New("truenas: vm log download failed")

// VMLog fetches the log of VM id: core.download("vm.log_file_download", [id],
// "vm.log", false) answers [job, path], then one HTTPS GET of that path on the
// NAS origin with the same pinned certificate (no redirects; the path must
// start with /_download/). Only the last VMLogMax bytes are kept; cut says
// older bytes were dropped.
func (c *Client) VMLog(ctx context.Context, id int64) (data []byte, cut bool, err error) {
	var res []json.RawMessage
	if err = c.query(ctx, "core.download", []any{"vm.log_file_download", []any{id}, "vm.log", false}, &res); err != nil {
		return nil, false, err
	}
	var path string
	if len(res) != 2 || json.Unmarshal(res[1], &path) != nil {
		return nil, false, fmt.Errorf("%w: unexpected answer", ErrDownload)
	}
	u, err := c.downloadURL(path)
	if err != nil {
		return nil, false, err
	}
	return c.fetchTail(ctx, u, VMLogMax)
}

// downloadURL joins path to the NAS origin, refusing anything but
// /_download/... on that origin.
func (c *Client) downloadURL(path string) (string, error) {
	if !strings.HasPrefix(path, "/_download/") || strings.Contains(path, "..") || strings.ContainsAny(path, "\\\r\n") {
		return "", fmt.Errorf("%w: bad path", ErrDownload)
	}
	nu, err := url.Parse(c.cfg.URL)
	if err != nil || nu.Host == "" {
		return "", fmt.Errorf("%w: bad NAS URL", ErrDownload)
	}
	u, err := url.Parse("https://" + nu.Host + path)
	if err != nil || u.Host != nu.Host || !strings.HasPrefix(u.Path, "/_download/") {
		return "", fmt.Errorf("%w: bad path", ErrDownload)
	}
	return u.String(), nil
}

// fetchTail does one GET of u and keeps the last max bytes of the body.
func (c *Client) fetchTail(ctx context.Context, u string, max int) ([]byte, bool, error) {
	if c.pin == nil {
		return nil, false, fmt.Errorf("%w: no certificate pin", ErrDownload)
	}
	hc := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: c.tlsConfig(), DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       60 * time.Second,
	}
	defer hc.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, fmt.Errorf("%w", ErrDownload)
	}
	resp, err := hc.Do(req)
	if err != nil { // a *url.Error holds the URL: drop it
		return nil, false, fmt.Errorf("%w: request failed", ErrDownload)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("%w: status %d", ErrDownload, resp.StatusCode)
	}
	var buf []byte
	cut := false
	chunk := make([]byte, 64<<10)
	for {
		n, rerr := resp.Body.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if len(buf) > 2*max { // keep memory bounded: trim to the tail now and then
			buf = append([]byte(nil), buf[len(buf)-max:]...)
			cut = true
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, false, fmt.Errorf("%w: read failed", ErrDownload)
		}
	}
	if len(buf) > max {
		buf, cut = buf[len(buf)-max:], true
	}
	return buf, cut, nil
}
