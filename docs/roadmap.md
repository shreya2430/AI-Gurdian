# Roadmap

## Implemented in the local MVP
- Local review of configurations, skills and plugin directories.
- Optional Cisco static scanning of tool snapshots.
- Local discovery, policy generation and stdio mediation for two profiles.
- Preview, install, restore and audit reports.
- Automated tests and a synthetic end-to-end fixture.

## Next release gates
1. Review the implementation and threat model with a second reviewer.
2. Test Claude Code integration on supported platforms and with real PostgreSQL servers.
3. Validate Cisco offline behavior under OS-enforced network isolation.
4. Run adversarial tests against supported server versions and measure proxy latency.
5. Conduct developer trials and record setup time, false positives and gaps.
6. Publish a versioned package after dependency, license and release review.

## Later
Add more client formats, HTTP transport, stronger OS isolation, change monitoring, policy approval workflows and evidence-grounded explanations as validated needs emerge.
