# Cross-Layer Security Framework — Application Layer (Week 3)

This repository contains the Week 3 scaffold for the "Cross-Layer Security
Framework for IoT and Edge Devices" project. Current scope: application
layer security only.

Structure created for Week 3:

```
cross-layer-security/
├── app/
│   ├── __init__.py
│   ├── server.py
│   ├── client.py
│   ├── auth.py
│   ├── database.py
│   ├── dnssec.py
│   └── config.py
├── database/
├── logs/
├── tests/
│   ├── __init__.py
├── .gitignore
├── README.md
└── requirements.txt
```

Notes — current state:
- No networking, authentication, DNSSEC, or sensor-data logic implemented.
- This is an initial skeleton; implement features in subsequent weeks.

DNSSEC Validation
------------------

This project uses a "DNSSEC-validating resolver based" architecture rather
than performing local cryptographic DNSSEC signature validation. Key points:

- The application sets the DNSSEC DO bit on queries to request DNSSEC
	records (RRSIG, DNSKEY, etc.).
- A trusted, DNSSEC-validating resolver (configurable) performs the actual
	cryptographic validation and sets the AD (Authenticated Data) bit when
	it considers the response validated.
- The application interprets the resolver's AD bit to classify responses as
	VALID (according to the resolver), UNSIGNED, INDETERMINATE, etc.
- The application does NOT verify RRSIG/DNSKEY/DS signatures locally, nor
	does it build a root-to-domain chain — full local validation is outside
	the scope of this implementation.

Defaults and demo
- Trusted fallback resolvers: `1.1.1.1` (Cloudflare), `8.8.8.8` (Google).
- To run the DNSSEC demo (uses live network queries):

```powershell
$env:DNSSEC_INTEGRATION = "1"
python -m pytest -q tests/test_dnssec_integration.py
python -c "from app import dnssec; dnssec.demo('ietf.org'); dnssec.demo('example.com')"
```

Limitations
- DNS queries are sent over ordinary UDP by default in this implementation.
	The transport is not authenticated or confidential; the AD bit only
	indicates the resolver's assessment, not an end-to-end cryptographic
	guarantee from the application itself.
- If you require local cryptographic validation, implement DNSKEY/DS
	fetching and RRSIG verification and establish a trust anchor; that is
	intentionally out of scope here.

Node.js IoT Simulator
---------------------

The standalone Node.js simulator generates one sensor reading for device
`node-device-01` using Node.js built-in modules only. It does not modify or
connect to the Python authentication, database, DNSSEC, client, or server
components.

Run it from the repository root with:

```powershell
node src/app_layer/node_simulator/simulator.js
```
