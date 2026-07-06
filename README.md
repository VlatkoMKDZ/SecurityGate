# SecurityGate

SecurityGate is a .NET 9 API security regression testing framework designed for CI/CD pipeline gates. It validates the security posture of deployed staging or test APIs from their OpenAPI/Swagger contract and fails the pipeline when configured regression thresholds are reached.

SecurityGate is not a SAST tool, DAST scanner, vulnerability scanner, or penetration testing framework. It focuses on repeatable regression checks for authentication, authorization, security headers, and information disclosure.

## Solution Structure

- `SecurityGate.CLI` - command-line entry point and dependency injection composition.
- `SecurityGate.Core` - shared models, OpenAPI discovery abstractions, scanner orchestration, and module contracts.
- `SecurityGate.Configuration` - YAML configuration loading, strong types, validation, and mapping.
- `SecurityGate.Modules` - authentication, RBAC authorization, security header, and disclosure validation modules.
- `SecurityGate.Reporting` - console report, JSON report, and pipeline gate logic.
- `SecurityGate.Tests` - unit and integration tests with mock APIs and OpenAPI documents.

## CLI Usage

```bash
securitygate scan --config securitygate.yml
```

or:

```bash
securitygate scan \
  --target https://staging.company.com \
  --swagger https://staging.company.com/swagger/v1/swagger.json
```

The CLI writes a console report and `securitygate-report.json`. Exit code `1` indicates the configured gate failed; exit code `0` indicates the gate passed.

## Configuration

See [`samples/securitygate.yml`](samples/securitygate.yml) for a full example.

```yaml
target: https://staging.company.com
swagger: https://staging.company.com/swagger/v1/swagger.json

tokens:
  admin: eyJ...
  manager: eyJ...
  user: eyJ...

rules:
  failOnCritical: true
  failOnHigh: true

tests:
  authentication: true
  authorization: true
  headers: true
  disclosure: true
```

### RBAC Rules

`roleAccess` maps endpoint path patterns to roles that are expected to receive successful responses. Any configured token role not listed for a matching pattern is expected to receive a non-success response.

```yaml
roleAccess:
  /api/admin:
    - admin
  /api/manager:
    - admin
    - manager
```

## Modules

### Authentication Validation

Discovers protected endpoints from OpenAPI security requirements and sends anonymous requests. A `200`, `201`, or `202` response produces a high-severity finding.

### Authorization Validation

Runs each protected endpoint with every configured role token. For endpoints matching `roleAccess`, lower-privilege successful responses are critical findings. The module records status codes, response lengths, and SHA-256 response body fingerprints.

### Security Headers Validation

Checks for:

- `Strict-Transport-Security`
- `Content-Security-Policy`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`

Severity can be configured per header.

### Information Disclosure Validation

Checks exposed OpenAPI/Swagger, health, and version endpoints, plus technology disclosure headers and stack trace patterns.

## Azure DevOps

An example Azure DevOps pipeline is available at [`.azuredevops/securitygate.yml`](.azuredevops/securitygate.yml). The SecurityGate scan step can be placed after deployment to a staging environment so the pipeline fails on security regressions.

## Development

```bash
dotnet restore SecurityGate.sln
dotnet build SecurityGate.sln --configuration Release
dotnet test SecurityGate.sln --configuration Release --collect:"XPlat Code Coverage"
```

## Extensibility

New modules implement `ISecurityModule` and are registered with dependency injection. The scanner depends only on the module abstraction, so future modules such as BOLA, IDOR, CORS, rate limiting, file upload validation, Azure configuration validation, API versioning validation, and secrets exposure detection can be added without modifying existing modules.
