WiFi-Defense-IOT

An IoT Application Security project (October 2026) focused on securing wireless communications, device authentication, and data exchange between embedded hardware and an IoT server platform.
Disclaimer: All configurations, network details, and certificates in this repository are strictly restricted to isolated virtual machines, local routers, ports, and test systems created solely for academic project and demonstration purposes. Nothing in this repository connects to live production infrastructure. It is shared openly for educational reference, inspiration, and security learning.

Overview:
This project demonstrates end-to-end security controls for connected IoT devices, combining embedded firmware development with secure platform integration:
* Embedded Firmware (PlatformIO): Microcontroller code structured for sensor/device operations and secure Wi-Fi connectivity.
* Certificate-Based Security: TLS/SSL certificates and keys (wifi-defense-certs/) used to authenticate devices and encrypt network traffic.
* IoT Platform Integration: Backend integration with the Mobius oneM2M IoT server platform (Mobius/) for structured resource management and access control.

Repository Structure:
WiFi-Defense-IOT/
├── Mobius/                 # Mobius oneM2M IoT platform configuration and integration files
├── include/                # C/C++ header files for the firmware
├── lib/                    # Custom and third-party embedded libraries
├── src/                    # Main microcontroller source code
├── test/                   # Unit and integration tests
├── wifi-defense-certs/     # Local TLS/SSL certificates and security credentials for demo use
├── platformio.ini          # PlatformIO build, board, and dependency configuration
└── LICENSE                 # MIT License

Getting Started:

Prerequisites:
* PlatformIO IDE (via VS Code) or PlatformIO Core (CLI)
* Compatible microcontroller board (configured in platformio.ini)
* Local isolated Wi-Fi access point / test network
* Local instance of the Mobius IoT server (optional, for full end-to-end demo)

Installation & Setup

1. Clone the repository:
git clone https://github.com/UltraZoner/WiFi-Defense-IOT.git
cd WiFi-Defense-IOT

2. Configure environment & certificates:
	• Review platformio.ini to verify your target board and library dependencies.
	• Update your isolated test network SSID, password, and server IP/port settings in the source headers (include/ or src/).
	• Ensure the demo certificates in wifi-defense-certs/ match your local broker/server setup (configure your own for personal use or tied to your own device).

3. Build and upload firmware:
pio run --target upload

4. Monitor serial output:
pio device monitor

License:
This project is licensed under the MIT License — see the LICENSE file for details.
