# Firewall Simulator

A console-based firewall simulation written in C++. The program demonstrates basic packet filtering by matching source and destination IP addresses, ports, and protocols against a configurable set of firewall rules.

## Features

- View the available IP addresses and protocols
- View, create, and manage firewall rules
- Add IP addresses to the in-memory database
- Test packets manually
- Generate random network traffic
- Allow or block packets using matching rules
- Track blocked traffic and intrusion attempts
- Display security alerts for blocked packets

## Default Data

The simulator starts with four IP addresses:

- `192.168.1.10`
- `10.0.0.5`
- `172.16.0.8`
- `8.8.8.8`

Supported protocols:

- `TCP`
- `UDP`
- `ICMP`

The initial rules are:

| Destination IP | Port | Protocol | Action |
|---|---:|---|---|
| `192.168.1.10` | 80 | TCP | ALLOW |
| `10.0.0.5` | 443 | TCP | BLOCK |
| `172.16.0.8` | 21 | TCP | BLOCK |

## How It Works

1. Enter packet details manually or generate random traffic.
2. The firewall checks the packet against each rule.
3. A packet is allowed only when the destination IP, port, and protocol match a rule with the `ALLOW` action.
4. A matching `BLOCK` rule or a packet that matches no rule is blocked.
5. Blocked packets increase the intrusion attempt counter and display a security alert.

The simulator currently works with data stored in memory. IP addresses and rules are reset when the program is restarted.

## Requirements

- A C++ compiler with C++ standard library support
- Windows or any platform supported by the chosen compiler

## Build and Run

### Windows with g++

```bash
g++ project.cpp -o project.exe
.\project.exe
```

### Windows with MSVC

```bat
cl project.cpp
project.exe
```

## Example Menu

```text
================ FIREWALL SIMULATOR =================
1. View IP Database
2. View Protocols
3. View Firewall Rules
4. Add New IP
5. Add New Rule
6. Manual Packet Test
7. Generate Random Traffic
8. View Intrusion Attempts
0. Exit
```

## Project Structure

```text
Firewall-simulator/
|-- project.cpp
|-- README.md
`-- .vscode/
```

## Limitations

- This is an educational simulation, not a real network firewall.
- Data is not persisted between runs.
- The IP database is limited to 10 entries.
- The rule database is limited to 20 entries.
- Rules are matched exactly; CIDR ranges and wildcard rules are not supported.
