# DHCP Query

Small Python utility that sends a DHCP discover broadcast and lists responding
servers with offer details.

## Requirements

- Python 3.10+
- Permission to bind to UDP/68 (usually run with `sudo`)

## Usage

```bash
sudo python3 dhcp_query.py
```

Common options:

```bash
sudo python3 dhcp_query.py --timeout 5 --count 10
sudo python3 dhcp_query.py --mac aa:bb:cc:dd:ee:ff --hostname test-host
```

## Options

- `--timeout` Seconds to wait for responses (default: 3.0)
- `--count` Max responses to read before exiting (default: 5)
- `--mac` Override client MAC (format: `aa:bb:cc:dd:ee:ff`)
- `--hostname` DHCP hostname option (default: local hostname)

## Output

The script prints each responding DHCP server and any offered details such as
IP offer, subnet, router, DNS servers, lease time, and vendor string.

## Notes

- Uses a DHCP discover broadcast to UDP/67 and listens on UDP/68.
- If you see `Permission denied binding to UDP/68`, rerun with `sudo`.
