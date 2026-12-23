package mcp

// list_vms (design §5, D36). The decode in internal/truenas keeps no display
// password, no disk serial and no QEMU argument text, so nothing here can leak
// them; every string is sanitized because names and paths come from the NAS.

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// VMDevice is one device of a VM; only the fields of its type are present.
type VMDevice struct {
	ID      int64  `json:"id"`
	Type    string `json:"type" jsonschema:"DISK, RAW, CDROM, NIC, DISPLAY, PCI or USB"`
	Order   int    `json:"order"`
	Summary string `json:"summary" jsonschema:"one line: the device in plain words"`

	Path           string `json:"path,omitempty"`
	Bus            string `json:"bus,omitempty" jsonschema:"DISK and RAW: the disk bus (AHCI or VIRTIO)"`
	Boot           *bool  `json:"boot,omitempty"`
	SizeGiB        int64  `json:"size_gib,omitempty" jsonschema:"RAW"`
	LogicalSector  int64  `json:"logical_sectorsize,omitempty"`
	PhysicalSector int64  `json:"physical_sectorsize,omitempty"`
	IOType         string `json:"iotype,omitempty"`
	NICType        string `json:"nic_type,omitempty"`
	Attach         string `json:"nic_attach,omitempty"`
	MAC            string `json:"mac,omitempty"`
	Protocol       string `json:"protocol,omitempty" jsonschema:"DISPLAY: SPICE or VNC"`
	Resolution     string `json:"resolution,omitempty"`
	Bind           string `json:"bind,omitempty"`
	Port           int64  `json:"port,omitempty"`
	WebPort        int64  `json:"web_port,omitempty"`
	Web            *bool  `json:"web,omitempty"`
	PasswordSet    *bool  `json:"password_set,omitempty" jsonschema:"DISPLAY: whether a password is set; the password is never shown"`
	PCI            string `json:"pci_device,omitempty"`
	USBVendor      string `json:"usb_vendor_id,omitempty"`
	USBProduct     string `json:"usb_product_id,omitempty"`
	USBController  string `json:"usb_controller,omitempty"`
	USBDevice      string `json:"usb_device,omitempty"`
}

// VM is one virtual machine.
type VM struct {
	ID                  int64      `json:"id"`
	Name                string     `json:"name"`
	Description         string     `json:"description,omitempty"`
	State               string     `json:"state" jsonschema:"TrueNAS's: RUNNING, STOPPED, SUSPENDED or ERROR"`
	Autostart           bool       `json:"autostart" jsonschema:"start when the NAS boots; a VM that crashed or was stopped stays off"`
	VCPUs               int        `json:"vcpus"`
	Cores               int        `json:"cores"`
	Threads             int        `json:"threads"`
	MemoryMiB           int64      `json:"memory_mib"`
	MinMemoryMiB        int64      `json:"min_memory_mib,omitempty"`
	CPUMode             string     `json:"cpu_mode"`
	CPUModel            string     `json:"cpu_model,omitempty"`
	Bootloader          string     `json:"bootloader"`
	SecureBoot          bool       `json:"secure_boot"`
	TPM                 bool       `json:"tpm"`
	HyperV              bool       `json:"hyperv_enlightenments"`
	EnsureDisplayDevice bool       `json:"ensure_display_device"`
	Time                string     `json:"time" jsonschema:"guest clock: LOCAL or UTC"`
	ShutdownTimeoutS    int        `json:"shutdown_timeout_s"`
	CustomQEMUArgs      bool       `json:"custom_qemu_args" jsonschema:"true when extra QEMU arguments are set; their text is never shown"`
	Devices             []VMDevice `json:"devices"`
}

// ListVMsOut is the list_vms result.
type ListVMsOut struct {
	Link
	Count              int   `json:"count"`
	AvailableMemoryMiB int64 `json:"available_memory_mib,omitempty" jsonschema:"memory TrueNAS could still give to VMs"`
	VMs                []VM  `json:"vms"`
}

const listVMsDescription = "Each VM: state, resources, devices. autostart acts only at NAS boot, so a crashed VM stays off; why it stopped is in get_system_logs source vm. Display passwords are never shown. " + untrustedShort

func bptr(b bool) *bool { return &b }

func (t *tools) listVMs(ctx context.Context, _ *sdk.CallToolRequest, _ struct{}) (*sdk.CallToolResult, ListVMsOut, error) {
	_, _, st := t.src.Snapshot()
	out := ListVMsOut{Link: t.link(st), VMs: []VM{}}
	if !st.Live() {
		return nil, out, nil
	}
	var (
		vms  []truenas.VM
		verr error
		mem  int64
	)
	parallel(
		func() { vms, verr = t.src.VMs(ctx) },
		func() { mem, _ = t.src.AvailableVMMemory(ctx) }, // best effort
	)
	if verr != nil {
		return nil, out, t.healthErr("list_vms", verr)
	}
	out.VMs = convVMs(vms)
	out.Count = len(out.VMs)
	out.AvailableMemoryMiB = mem >> 20
	return nil, out, nil
}

func convVMs(vms []truenas.VM) []VM {
	out := make([]VM, 0, len(vms))
	for _, v := range vms {
		o := VM{ID: v.ID, Name: Sanitize(v.Name), Description: Sanitize(v.Description), State: Sanitize(v.Status.State),
			Autostart: v.Autostart, VCPUs: v.VCPUs, Cores: v.Cores, Threads: v.Thread, MemoryMiB: v.MemoryMiB,
			MinMemoryMiB: v.MinMemoryMiB, CPUMode: Sanitize(v.CPUMode), CPUModel: Sanitize(v.CPUModel),
			Bootloader: Sanitize(v.Bootloader), SecureBoot: v.SecureBoot, TPM: v.TPM, HyperV: v.HyperV,
			EnsureDisplayDevice: v.EnsureDisp, Time: Sanitize(v.Time), ShutdownTimeoutS: v.ShutdownTimeout,
			CustomQEMUArgs: v.CustomQEMUArgs, Devices: []VMDevice{}}
		for _, d := range v.Devices {
			o.Devices = append(o.Devices, convVMDevice(d))
		}
		sort.SliceStable(o.Devices, func(i, j int) bool {
			if o.Devices[i].Order != o.Devices[j].Order {
				return o.Devices[i].Order < o.Devices[j].Order
			}
			return o.Devices[i].ID < o.Devices[j].ID
		})
		out = append(out, o)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func convVMDevice(d truenas.VMDevice) VMDevice {
	s := Sanitize
	o := VMDevice{ID: d.ID, Type: s(d.Type), Order: d.Order}
	switch d.Type {
	case "DISK", "RAW", "CDROM":
		o.Path, o.Bus = s(d.Path), s(d.Bus)
		o.LogicalSector, o.PhysicalSector, o.IOType = d.LogicalSector, d.PhysicalSector, s(d.IOType)
		if d.Type == "RAW" {
			o.Boot, o.SizeGiB = bptr(d.Boot), d.SizeGiB
		}
		if d.Type == "CDROM" {
			o.Bus, o.LogicalSector, o.PhysicalSector, o.IOType = "", 0, 0, ""
		}
		o.Summary = strings.TrimSpace(d.Type + " " + o.Path + " " + o.Bus)
	case "NIC":
		o.NICType, o.Attach, o.MAC = s(d.NICType), s(d.Attach), s(d.MAC)
		o.Summary = strings.TrimSpace("NIC " + o.Attach + " " + o.NICType + " " + o.MAC)
	case "DISPLAY":
		o.Protocol, o.Resolution, o.Bind = s(d.Protocol), s(d.Resolution), s(d.Bind)
		o.Port, o.WebPort, o.Web, o.PasswordSet = d.Port, d.WebPort, bptr(d.Web), bptr(d.PasswordSet)
		pw := "no password"
		if d.PasswordSet {
			pw = "password set"
		}
		o.Summary = fmt.Sprintf("DISPLAY %s %s on %s:%s, %s", o.Protocol, o.Resolution, o.Bind, strconv.FormatInt(d.Port, 10), pw)
	case "PCI":
		o.PCI = s(d.PCI)
		o.Summary = "PCI " + o.PCI
	case "USB":
		o.USBVendor, o.USBProduct, o.USBController, o.USBDevice = s(d.USBVendor), s(d.USBProduct), s(d.USBController), s(d.USBDevice)
		o.Summary = strings.TrimSpace("USB " + o.USBVendor + ":" + o.USBProduct + " " + o.USBDevice)
	default:
		o.Summary = o.Type
	}
	return o
}

// OverviewVMs is the get_overview VM part.
type OverviewVMs struct {
	Count            int          `json:"count"`
	ByState          []StateCount `json:"by_state" jsonschema:"VMs per state, most first"`
	StoppedAutostart []string     `json:"stopped_autostart" jsonschema:"VMs set to autostart that are not running now: they stay off until started or the NAS boots, at most 10"`
}

func overviewVMs(vms []truenas.VM) OverviewVMs {
	o := OverviewVMs{Count: len(vms), ByState: []StateCount{}, StoppedAutostart: []string{}}
	by := map[string]int{}
	for _, v := range vms {
		by[v.Status.State]++
		if v.Autostart && v.Status.State != "RUNNING" && len(o.StoppedAutostart) < OverviewItems {
			o.StoppedAutostart = append(o.StoppedAutostart, Sanitize(v.Name))
		}
	}
	for st, n := range by {
		o.ByState = append(o.ByState, StateCount{State: Sanitize(st), Count: n})
	}
	sort.Slice(o.ByState, func(i, j int) bool {
		a, b := o.ByState[i], o.ByState[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.State < b.State
	})
	sort.Strings(o.StoppedAutostart)
	return o
}
