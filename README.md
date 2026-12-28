# rtl8188cus-win98

WPA2 Wi-Fi on **Windows 98 SE** with a cheap USB stick that never had a Windows 98 driver.

This project converts Realtek's Windows XP driver for the RTL8188CUS so that it loads and works on Windows 98 SE.
It also contains a small Wi-Fi client with its own WPA2-PSK implementation, and a fix for boards whose BIOS makes
USB 2.0 unusably slow under Windows 98.

![Connected](docs/connected.png)

## What is in here

| Folder | Content |
| --- | --- |
| `driver/` | `convert.py` and `shim.S` turn the XP driver into a Windows 98 SE driver, `W98WLAN.INF` installs it |
| `wlan/` | `WLAN.EXE`: scan, connect (WPA2-PSK/AES), remember the network, reconnect |
| `usb2/` | `EHCIOWN.COM`: takes the USB 2.0 controller over from the BIOS before Windows starts |

The Realtek driver itself is **not** included, because it is not mine to redistribute. You need your own copy.

## Hardware

Tested with one stick only: Realtek RTL8188CUS, USB ID `0bda:8176`, on an Intel G31/ICH7 board.

The XP driver also covers other sticks of the RTL8188CU/RTL8192CU family. They will probably work after adding their
USB ID to `W98WLAN.INF`, but nobody has tried yet. Reports are welcome.

## Requirements

- Windows 98 SE with USB 2.0 support, for example [NUSB 3.6](https://www.philscomputerlab.com/windows-98-usb-storage-driver.html)
- WinPcap 3.1, the last version for Windows 98
- Realtek's Windows XP driver `rtwlanu.sys`, version 1021.3.0912.2012, for example from
  [usb-wdm-nonfree](https://github.com/yeokm1/usb-wdm-nonfree)
- To build: Linux with Python 3, clang, lld, LLVM tools and binutils

## Build

```sh
driver/convert.py /path/to/rtwlanu.sys driver/RTWLANU.SYS
wlan/build.sh
usb2/build.sh
```

`convert.py` stops if the input is a different driver version.

## Install

Make a backup first. This is a kernel driver on an operating system without memory protection worth mentioning.

1. Install USB 2.0 support and WinPcap 3.1.
2. Create `C:\WLAN` and copy `RTWLANU.SYS`, `W98WLAN.INF`, `WLAN.EXE` and `EHCIOWN.COM` into it.
3. Add this line to `C:\AUTOEXEC.BAT` and restart (Intel chipsets, see below):
   ```
   C:\WLAN\EHCIOWN.COM
   ```
4. Plug in the stick and point the hardware wizard to `C:\WLAN`.
5. In the network settings, open *TCP/IP -> Realtek RTL8188CUS* and set a **fixed IP address**, gateway and DNS server.
   In the properties of the adapter, remove the bindings to *Client for Microsoft Networks* and *File and printer sharing*.
6. Start `WLAN.EXE`, select your network, enter the password and click *Connect*.

To connect at every start, tick *Remember* and import this:

```
REGEDIT4

[HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run]
"WirelessLAN"="C:\\WLAN\\WLAN.EXE /a"
```

## Limits

- WPA2-PSK with AES only. No WPA3, no enterprise networks, no hidden networks, no WEP.
- With DHCP, Windows 98 waits for an address while the stick is not connected yet, and the whole PC freezes for about
  half a minute. That is why a fixed address is recommended.
- With the Microsoft client bound to the adapter, unplugging the stick can freeze Windows.
- *Remember* stores the derived network key unencrypted in `C:\WLAN\WLAN.KEY`. Windows 98 has no way to protect it.
- Unplug the stick only when you do not need the connection. Surprise removal works, but takes a few seconds.

## Slow or freezing USB 2.0: `EHCIOWN.COM`

On the test board every USB 2.0 transfer took about half a second. Copying 1 MB from a USB drive took more than
30 seconds, and the Wi-Fi driver seemed to hang because it reads its configuration in hundreds of tiny transfers.

The BIOS keeps ownership of the EHCI controller and handles its interrupts in system management mode. Windows XP takes
the controller over with the documented `USBLEGSUP` handoff. The EHCI driver for Windows 98 does not, so it never sees
the interrupts and only notices finished transfers with a slow timer.

`EHCIOWN.COM` does the handoff from `AUTOEXEC.BAT`. The same copy then takes less than three seconds. It helps with every
USB 2.0 device, not only with Wi-Fi. It only touches Intel EHCI controllers on PCI bus 0.
Do not run it from within Windows: the driver is already using the controller by then, and the PC freezes.

## How the driver conversion works

Windows 98 SE can load WDM and NDIS 5.0 drivers, but this one expects XP. `convert.py` adds a new section with
replacement functions, rebuilds the import tables and relocations, redirects the driver's callbacks, and changes one
byte of the original code.

- **Missing functions.** Six imports do not exist on Windows 98 SE, for example `IoReuseIrp` and
  `MmMapLockedPagesSpecifyCache`. `shim.S` implements them.
- **Loader.** Windows 98 wants one contiguous, zero terminated import table per DLL, and the PE header near the start of
  the file.
- **Pools.** The driver allocates packet and buffer pools with zero descriptors. XP grows them, Windows 98 takes the zero
  literally.
- **Wrong pool handle.** The receive path passes the packet pool where the buffer pool belongs. XP ignores the argument,
  Windows 98 crashes. This is the one changed byte.
- **Timers.** The driver is deserialized. Windows 98 still takes the miniport lock for miniport timers and deadlocks,
  so plain NDIS timers are used, raised to `DISPATCH_LEVEL`.
- **Stack size.** Kernel stacks have 12 KB on XP, but only 4 KB on Windows 98, and timers and USB completions run on top
  of whatever thread happens to be active. This driver needs up to 5.5 KB. The overflow goes into a page that all threads
  share, so it is silent at first and crashes something unrelated later. Every call into the driver therefore switches
  to one of 16 private 16 KB stacks.
- **Waits that fail.** Windows 98 aborts `KeWaitForSingleObject` with -1 when the calling program is being terminated, or
  when a callback runs on top of a blocked thread. The driver does not check that and frees a USB request that is still
  in flight. The result is bug check 0xD2 in `usbport.sys`, a corrupted kernel heap, or an endless loop. The replacement
  polls until the request is really finished.
- **Callbacks that must not wait.** Windows 98 calls `CheckForHang` and the shutdown handler at `PASSIVE_LEVEL` on top of
  a blocked thread. `CheckForHang` is raised to `DISPATCH_LEVEL`, where the driver uses its non-blocking path. The
  shutdown handler only sets the driver's own "stopped" flags.

`WLAN.EXE` controls the driver through NDIS OIDs and WinPcap's `PACKET.DLL`. It does the WPA2 key derivation, 4-way
handshake and group rekeying itself, and hands the keys to the driver, which encrypts the traffic.

## Legal

The code in this repository is under the [MIT license](LICENSE). It contains no Realtek or Microsoft code.
The settings in `W98WLAN.INF` are taken from Realtek's XP INF file. WinPcap is not included.
Realtek, Windows and other names belong to their owners. No warranty.
