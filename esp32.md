# Tunnelbun — ESP32 and IoT Agent Support

## 1. Overview

Extend Tunnelbun to support ESP32-based microcontrollers as first-class devices within its private WireGuard network.

ESP32 devices should be capable of running lightweight Tunnelbun agents, collecting sensor data, transmitting signals, receiving commands, hosting lightweight services and making requests to other authorised devices, applications and AI agents.

Devices should be dynamically configurable through the existing Tunnelbun dashboard without requiring firmware recompilation for ordinary hardware configuration changes.

This document defines the intended architecture and future implementation roadmap. **Implementation is deferred until explicitly requested.**

## 2. Core Objectives

- Treat IoT devices as first-class Tunnelbun network participants.
- Provide secure, private communication without requiring public endpoints.
- Support dynamically configurable sensor matrices and actuators.
- Enable bidirectional communication between IoT devices, applications and AI agents.
- Provide lightweight HTTP and MQTT service hosting directly on supported devices.
- Integrate with existing Tunnelbun identity, networking, permissions and service discovery.
- Provide intuitive onboarding for non-technical users.
- Support local operation without requiring external cloud services.
- Preserve compatibility with existing desktop, server, Kubernetes and agent workloads.

## 3. Architecture

```text
                    Tunnelbun Controller
                 Identity / Configuration
                  Policies / Management
                           |
                  Private WireGuard VPN
                           |
        +------------------+------------------+
        |                  |                  |
    ESP32 Agent        AI Agents         Applications
        |            Pipkin / Hermes     Kubernetes
        |                  |                  |
        +------------------+------------------+
        |       Private Requests / Events     |
        |
   Hardware Interfaces
        |
   +----+-----+---------+----------+
   |          |         |          |
 Sensors   Actuators   Relays   Peripherals
```

### 3.1 Control Plane

The existing Tunnelbun controller remains responsible for:

- Device registration and enrolment.
- Identity and credential management.
- Network membership.
- WireGuard peer configuration.
- Device capabilities and service discovery.
- Dynamic hardware configuration.
- Access control and approval policies.
- Firmware distribution.
- Device health and observability.

### 3.2 Data Plane

Devices communicate directly over the private network wherever connectivity permits.

Supported communication mechanisms should include:

- HTTP/HTTPS requests.
- MQTT publish/subscribe.
- TCP and UDP services.
- Event-driven messaging.
- Direct device-to-device communication.
- Gateway-assisted communication where direct connectivity is unavailable.

The controller should not become a mandatory intermediary for every sensor reading or device request.

## 4. Firmware Architecture

### 4.1 Technology

Use ESP-IDF with C/C++ and FreeRTOS as the initial firmware foundation.

The ESP32 agent should implement a resource-efficient subset of the existing Tunnelbun agent protocol.

Do not attempt to port the complete Go agent to the microcontroller.

### 4.2 Target Hardware

| Platform            | Intended Use                                  |
| ------------------- | --------------------------------------------- |
| ESP32               | General-purpose IoT devices                   |
| ESP32-S3            | Primary development platform                  |
| ESP32-C3            | Low-cost, low-power devices                   |
| ESP32-C6            | Additional wireless capabilities              |
| ESP32-S3 with PSRAM | Larger sensor matrices and advanced workloads |

Hardware support should be capability-driven rather than assuming all ESP32 variants provide identical functionality.

### 4.3 Agent Responsibilities

- Establish Wi-Fi connectivity.
- Enrol with the Tunnelbun controller.
- Generate and securely store device credentials.
- Establish embedded WireGuard connectivity.
- Receive network and peer configuration.
- Synchronise device configuration.
- Advertise device capabilities.
- Collect and transmit sensor readings.
- Receive and execute authorised commands.
- Host lightweight network services.
- Report device health.
- Recover from connectivity interruptions.
- Support signed firmware updates.

### 4.4 Runtime Components

- Network manager.
- WireGuard transport.
- Enrolment client.
- Configuration synchronisation.
- Hardware driver registry.
- Sensor scheduler.
- Actuator controller.
- Event dispatcher.
- HTTP client/server.
- MQTT client.
- Local automation engine.
- Credential storage.
- OTA update manager.
- Watchdog and recovery manager.

Components should be modular and individually configurable to minimise firmware size and memory consumption.

## 5. Dynamic Hardware Configuration

### 5.1 Supported Interfaces

| Interface | Example Usage                       |
| --------- | ----------------------------------- |
| GPIO      | Switches, buttons, relays           |
| ADC       | Moisture, voltage, analogue sensors |
| PWM       | Motors, LEDs, servos                |
| I²C       | Environmental sensors, displays     |
| SPI       | Displays, storage, sensor arrays    |
| UART      | GPS, serial peripherals             |
| BLE       | Nearby sensors and peripherals      |
| Wi-Fi     | Network communication               |

### 5.2 Initial Driver Catalogue

- DHT11 / DHT22.
- BME280 / BMP280.
- DS18B20.
- SHT31.
- BH1750.
- Analogue soil moisture sensors.
- PIR motion sensors.
- Ultrasonic distance sensors.
- Digital switches.
- Relays.
- PWM-controlled motors and servos.
- Generic ADC inputs.
- Generic GPIO inputs and outputs.

Additional drivers should be independently extensible.

### 5.3 Configuration Model

Hardware configuration should be declarative and versioned.

Example illustrative device configuration:

```yaml
apiVersion: tunnelbun.io/v1alpha1
kind: IoTDevice

metadata:
  name: greenhouse-controller

spec:
  network: greenhouse
  platform: esp32-s3

  telemetry:
    enabled: true
    interval: 30s
    retention: none
    transport: mqtt

  interfaces:
    - name: environmental-bus
      type: i2c
      sda: 8
      scl: 9
      frequency: 100000

  sensors:
    - name: environment
      driver: bme280
      interface: environmental-bus
      address: 0x76
      interval: 30s

    - name: soil-moisture
      driver: analog
      pin: 4
      interval: 60s

  actuators:
    - name: water-pump
      driver: relay
      pin: 16
      defaultState: off
      failSafeState: off
      maximumActivation: 30s
      requiresAuthorization: true

  services:
    - name: sensor-api
      protocol: http
      port: 8080
      visibility: private

  rules:
    - name: high-temperature
      when:
        sensor: environment.temperature
        operator: greaterThan
        value: 35
      then:
        action: publishEvent
        event: temperature.high
```

The controller must validate configuration against the device's reported capabilities, board-specific pin restrictions, resource limits and supported drivers.

Invalid configurations must not replace the last known working configuration.

## 6. Device Communication

### 6.1 Telemetry

Devices should publish structured sensor readings and operational metrics.

Example:

```json
{
  "device": "greenhouse-controller",
  "sensor": "environment",
  "timestamp": "2026-12-20T12:00:00Z",
  "sequence": 1042,
  "readings": {
    "temperature_c": 28.4,
    "humidity_percent": 78.0,
    "pressure_hpa": 1012.3
  }
}
```

Telemetry should support:

- Periodic reporting.
- Event-driven reporting.
- Threshold-based reporting.
- Configurable sampling intervals.
- Bounded offline buffering.
- Optional historical retention.
- Zero Data Retention operation.
- Backpressure and rate limiting.

### 6.2 MQTT

Provide an optional private MQTT broker as a managed Tunnelbun application.

Suggested topic structure:

```text
tunnelbun/v1/devices/{device_id}/telemetry/{sensor}
tunnelbun/v1/devices/{device_id}/events/{event}
tunnelbun/v1/devices/{device_id}/commands/{command}
tunnelbun/v1/devices/{device_id}/responses/{request_id}
tunnelbun/v1/devices/{device_id}/status
```

Broker access must be scoped to authenticated device identities and authorised topics.

MQTT should not be a mandatory dependency for basic device communication.

### 6.3 Device-Hosted Services

ESP32 devices should be capable of hosting lightweight services accessible through their private Tunnelbun address.

Illustrative endpoints:

```text
GET  /health
GET  /capabilities
GET  /sensors
GET  /sensors/{name}
GET  /actuators
POST /actuators/{name}/commands
GET  /status
```

Example private request:

```bash
curl https://greenhouse-controller.home.arpa/sensors
```

Service names should be registered through Tunnelbun's existing private DNS and service discovery mechanisms.

Native multicast and mDNS support should be investigated separately. WireGuard connectivity alone does not guarantee multicast discovery.

### 6.4 Device-Initiated Requests

An ESP32 agent should also be capable of initiating requests to:

- Other ESP32 devices.
- Desktop and server agents.
- Kubernetes applications.
- Private databases and message brokers through suitable application APIs.
- Pipkin and Hermes agents.
- Locally hosted inference services.
- Authorised external services where network policy permits.

## 7. AI Agent and MCP Integration

IoT devices should participate in Tunnelbun's existing agent ecosystem.

Authorised AI agents should be capable of discovering devices, inspecting their capabilities, querying readings, subscribing to events and requesting permitted operations.

### 7.1 Proposed MCP Tools

| Tool                       | Purpose                          |
| -------------------------- | -------------------------------- |
| `iot_list_devices`         | Discover authorised IoT devices  |
| `iot_get_device`           | Inspect device information       |
| `iot_get_capabilities`     | Discover supported operations    |
| `iot_read_sensor`          | Retrieve current sensor readings |
| `iot_query_telemetry`      | Query retained readings          |
| `iot_subscribe_events`     | Subscribe to device events       |
| `iot_get_actuator_state`   | Inspect actuator state           |
| `iot_execute_command`      | Request an authorised operation  |
| `iot_update_configuration` | Request configuration changes    |
| `iot_get_health`           | Inspect device health            |
| `iot_list_services`        | Discover device-hosted services  |

MCP operations must integrate with existing Tunnelbun OAuth, identity, approval and audit mechanisms.

### 7.2 Example Workflows

- An AI agent monitors greenhouse conditions and recommends irrigation.
- A motion sensor triggers a request to a private camera application.
- A temperature sensor requests local inference for anomaly detection.
- An ESP32 requests information from a privately hosted application.
- Multiple devices coordinate environmental monitoring.
- A server agent adjusts reporting intervals based on operating conditions.

The ESP32 agent should remain deterministic by default. Running an LLM directly on the microcontroller is not a requirement.

## 8. Local Automation

Devices should optionally support bounded, declarative automation rules.

Supported conditions may include:

- Sensor thresholds.
- GPIO state changes.
- Scheduled events.
- Network connectivity changes.
- Received messages.
- Device health conditions.

Supported actions may include:

- Publish telemetry.
- Emit an event.
- Change an authorised GPIO output.
- Make an HTTP request.
- Publish an MQTT message.
- Enter a low-power state.

Local rules should continue operating during controller or VPN outages where safe.

Arbitrary remote code execution must not be introduced as a configuration feature.

## 9. Security

### 9.1 Device Identity

Every device must possess an independent identity.

Requirements:

- Unique WireGuard key pair.
- Independent device credentials.
- Single-use, expiring enrolment codes.
- Secure credential storage.
- Credential rotation.
- Immediate revocation.
- No shared default credentials.

### 9.2 Network Isolation

IoT devices must use existing Tunnelbun network membership and access policies.

Support:

- Dedicated IoT networks.
- Device-to-device permissions.
- Application-specific access.
- Restricted outbound connectivity.
- Gateway access policies.
- Agent-specific permissions.
- Default-deny access to unrelated networks.

### 9.3 Hardware Security

Where supported by the selected hardware:

- Secure Boot.
- Flash encryption.
- Encrypted NVS storage.
- Signed firmware.
- Firmware rollback protection.
- Protected cryptographic keys.
- Watchdog recovery.

Production security settings must be distinguished from development settings, particularly where enabling hardware security involves irreversible eFuse changes.

### 9.4 Actuator Safety

Physical operations require additional safeguards.

- Explicit actuator permissions.
- Safe default states.
- Maximum activation durations.
- Command expiration.
- Replay protection.
- Local emergency overrides.
- Configurable approval requirements.
- Rate limits.
- Safe behaviour during connectivity loss.
- Command acknowledgement and execution status.

AI agents must not automatically receive unrestricted access to physical actuators.

### 9.5 Zero Data Retention

Integrate with Tunnelbun's existing ZDR policies.

When enabled:

- Do not persist historical sensor readings.
- Do not retain command payloads unnecessarily.
- Disable persistent MQTT messages and sessions where appropriate.
- Use bounded volatile buffering.
- Avoid logging sensitive telemetry.
- Clearly distinguish required device configuration from retained operational data.

ZDR guarantees must account for brokers, device storage, logs, backups and downstream consumers.

## 10. User Experience

### 10.1 Onboarding Workflow

The dashboard should provide a dedicated **Add IoT Device** workflow.

1. Select the ESP32 board.
2. Connect the device through USB.
3. Flash the appropriate Tunnelbun firmware.
4. Configure Wi-Fi through local provisioning.
5. Enrol using a single-use code.
6. Select the Tunnelbun network.
7. Verify connectivity.
8. Configure sensors and actuators.
9. Configure service and agent permissions.
10. Begin operating the device.

Browser-based flashing should be supported where Web Serial and compatible browsers are available.

Provide a straightforward offline flashing alternative.

Users should not need to install ESP-IDF, compile firmware, configure WireGuard manually or run ad hoc scripts for ordinary onboarding.

### 10.2 Device Dashboard

Each IoT device should expose:

- Online/offline status.
- Private IP address.
- Private DNS name.
- Hardware model.
- Firmware version.
- Wi-Fi signal strength.
- Available memory.
- Uptime.
- Battery status where applicable.
- Connected sensors.
- Current readings.
- Actuator states.
- Hosted services.
- Network permissions.
- Authorised agents.
- Configuration version.
- Firmware update availability.

### 10.3 Configuration Interface

Provide guided forms for:

- Adding and removing sensors.
- Selecting hardware interfaces.
- Assigning pins.
- Configuring reporting intervals.
- Defining thresholds.
- Configuring actuator safeguards.
- Managing local automation rules.
- Managing service exposure.
- Managing agent permissions.

Include board-specific pin validation and conflict detection.

Preserve Tunnelbun's server-rendered HTML/CSS approach. JavaScript should be limited to functionality that genuinely requires browser APIs, such as firmware flashing.

### 10.4 Lifecycle Management

The dashboard must support:

- Enrolment.
- Configuration.
- Pause and resume.
- Credential renewal.
- Connectivity diagnostics.
- Firmware updates.
- Configuration rollback.
- Device revocation.
- Factory reset.
- Device removal.

Interrupted onboarding must be resumable and idempotent.

Do not reproduce the fragmented, manually operated provisioning workflows encountered during Kubernetes and GPU onboarding.

## 11. Persistence

Use the existing Tunnelbun persistence architecture.

- PostgreSQL support.
- SQLite support.
- Entity-level persistence.
- Existing identity and network relationships.
- No separate mandatory database for IoT functionality.

Suggested entities:

```text
iot_devices
iot_device_capabilities
iot_device_configurations
iot_device_interfaces
iot_sensors
iot_actuators
iot_services
iot_automation_rules
iot_command_requests
iot_firmware_releases
iot_firmware_deployments
iot_telemetry_policies
iot_telemetry_readings
```

Historical telemetry storage should remain optional.

Avoid storing unbounded telemetry in the controller's primary operational database. Larger deployments may use a separate time-series backend.

## 12. Repository Structure

Proposed additions:

```text
tunnelbun/
├── firmware/
│   └── esp32/
│       ├── CMakeLists.txt
│       ├── sdkconfig.defaults
│       ├── partitions.csv
│       ├── main/
│       ├── boards/
│       ├── components/
│       │   ├── tunnelbun/
│       │   ├── wireguard/
│       │   ├── provisioning/
│       │   ├── configuration/
│       │   ├── telemetry/
│       │   ├── messaging/
│       │   ├── sensors/
│       │   ├── actuators/
│       │   ├── automation/
│       │   ├── services/
│       │   ├── security/
│       │   └── ota/
│       └── tests/
├── internal/
│   └── iot/
│       ├── devices/
│       ├── capabilities/
│       ├── configuration/
│       ├── telemetry/
│       ├── commands/
│       ├── automation/
│       ├── services/
│       └── firmware/
├── deploy/
└── docs/
    └── iot/
```

Adapt this structure to the existing repository conventions when implementation begins. Do not duplicate existing identity, networking, persistence or authorisation components.

## 13. Development Roadmap

### P0 — Foundational Device Support

- [ ] Review the existing Tunnelbun agent protocol.
- [ ] Define a resource-efficient embedded agent protocol.
- [ ] Establish the ESP-IDF firmware project.
- [ ] Establish reproducible firmware builds.
- [ ] Implement ESP32-S3 support.
- [ ] Implement embedded WireGuard connectivity.
- [ ] Implement device identity and enrolment.
- [ ] Implement configuration synchronisation.
- [ ] Implement private DNS resolution.
- [ ] Implement device capability reporting.
- [ ] Implement basic HTTP client and server functionality.
- [ ] Implement GPIO and ADC support.
- [ ] Implement the IoT device dashboard.
- [ ] Implement guided firmware flashing and onboarding.
- [ ] Implement device removal and revocation.
- [ ] Validate connectivity on physical hardware.

### P1 — Dynamic IoT and Agent Integration

- [ ] Implement the hardware driver registry.
- [ ] Implement I²C, SPI, UART and PWM support.
- [ ] Implement the initial sensor catalogue.
- [ ] Implement dynamic hardware configuration.
- [ ] Implement configuration validation and rollback.
- [ ] Implement private MQTT integration.
- [ ] Implement event subscriptions.
- [ ] Implement device-to-device requests.
- [ ] Implement service registration and discovery.
- [ ] Implement actuator commands and safety policies.
- [ ] Implement MCP tools.
- [ ] Integrate Pipkin and Hermes workflows.
- [ ] Implement signed OTA updates and rollback.
- [ ] Integrate ZDR policies.
- [ ] Implement credential rotation.
- [ ] Implement operational diagnostics.

### P2 — Advanced Device Capabilities

- [ ] Implement local automation rules.
- [ ] Implement battery monitoring.
- [ ] Implement deep sleep and power optimisation.
- [ ] Implement bounded offline buffering.
- [ ] Implement optional historical telemetry.
- [ ] Implement telemetry visualisation.
- [ ] Expand supported ESP32 variants.
- [ ] Expand the hardware driver catalogue.
- [ ] Investigate BLE peripheral management.
- [ ] Investigate native multicast discovery.
- [ ] Investigate lightweight on-device inference.
- [ ] Implement fleet configuration templates.
- [ ] Implement staged firmware rollouts.
- [ ] Implement bulk device management.

## 14. Testing and Validation

### Automated Testing

- Firmware compilation across supported targets.
- Configuration parsing and validation.
- Hardware capability validation.
- Sensor driver tests using mocked interfaces.
- Enrolment protocol tests.
- Credential lifecycle tests.
- Network policy tests.
- Telemetry ingestion tests.
- Command replay protection.
- Actuator safety validation.
- Configuration rollback tests.
- OTA signature verification.
- ZDR compliance tests.
- Controller integration tests.

### Physical Hardware Testing

- Wi-Fi reconnection.
- WireGuard interoperability.
- Memory and flash consumption.
- Long-running stability.
- Multiple simultaneous sensors.
- Concurrent network requests.
- Power consumption.
- Deep sleep recovery.
- Firmware update recovery.
- Network interruption recovery.
- Physical actuator fail-safe behaviour.

Do not claim hardware compatibility or production readiness based solely on successful firmware compilation.

## 15. Architectural Constraints

- Prioritise simple and frictionless user workflows.
- Avoid mandatory external cloud services.
- Avoid requiring users to understand networking internals.
- Avoid manual provisioning scripts during ordinary operation.
- Preserve existing Tunnelbun functionality.
- Reuse existing controller APIs and infrastructure where appropriate.
- Keep firmware resource consumption bounded.
- Do not expose arbitrary remote execution.
- Keep device permissions explicit and narrowly scoped.
- Support local operation and ZDR.
- Maintain reproducible builds and signed releases.
- Prefer declarative configuration and idempotent reconciliation.
- Keep device-specific functionality modular.

## 16. Outstanding Technical Decisions

The following require investigation before implementation:

- Selection and security review of an embedded WireGuard implementation.
- Compatibility between embedded WireGuard and existing Tunnelbun peer configuration.
- Minimum flash, RAM and PSRAM requirements.
- Firmware partition layout.
- Embedded TLS and certificate management.
- Enrolment transport and protocol compatibility.
- MQTT broker selection.
- Direct peer connectivity and NAT traversal limitations.
- Telemetry retention architecture.
- Board-specific hardware capabilities.
- Firmware signing and release infrastructure.
- Browser-based flashing compatibility.
- Device discovery across constrained networks.

## 17. Implementation Status

**Status: Planned — implementation deferred.**

This document serves as architectural context for a future development milestone.

When implementation is explicitly requested, begin by reviewing the current Tunnelbun repository and identifying reusable networking, identity, agent, persistence, service discovery, MCP and dashboard components.

Proceed incrementally through P0 before introducing advanced IoT functionality.

The intended outcome is a unified private network in which microcontrollers, computers, servers, Kubernetes applications and AI agents can securely discover, communicate with and operate alongside one another.
