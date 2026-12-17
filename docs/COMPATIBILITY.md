# Compatibility and evidence boundaries

Use the [v0.1.0 qualification record](verification/v0.1.0.md) for the current
release status. A command that works in a source checkout may require files
that the installed package does not ship.

## Choose the right installation

| Where you run COPS | What to try | What the result tells you |
| --- | --- | --- |
| Repository root with Python 3.14 | `python3 -m cops validate`, then `python3 -m cops demo soc-investigation-workbench` and `python3 -m cops check soc-investigation-workbench` | Catalog validation and the selected package's synthetic workflow and checks. |
| Installed wheel outside the checkout | `cops list --skills --json` and `cops diagnostics --package sentinel-hunt-workbench --json` | Which bundled skills the CLI can find and the selected package's diagnostic results. Catalog commands such as `info`, `demo` and `check` require the source tree. |
| [Standalone copy](HEADLESS_AGENT_WORKFLOWS.md) | Run `python3.14 -I -B cops_headless.py --verify` inside the extracted directory. | The bundle matches its local manifest. Verify the origin of the archive and its digest separately before running any code. |
| [Installed assistant skills](skill-installation.md) | Start a new client session in the prepared project, confirm discovery and run a supported synthetic example. | Discovery and invocation are separate observations for that client, version and operating system. |
| [Portable plugin export](PORTABLE_EXPANSION.md) | Compare the export and its declared files with the package's verification playbook. | A complete export still needs an installation test in each claimed host. |

The [host compatibility record](harness-compat.md) distinguishes client
configuration from observed behavior. Checking generated Copilot, Claude Code
or Codex manifests against the catalog establishes structural agreement only.
A local example cannot establish access to a cloud tenant, the quality of
live data or how a provider will execute a query.

## Read the support fields

Each package's `package.json` records maturity separately from four
[support fields](../catalog/schemas/package.schema.json).

| Field | Evidence to look for |
| --- | --- |
| `structural_validation` | Catalog, schema, declared files and manifest checks. |
| `offline_workflow` | Documented inputs, expected results and observed output from a local run. |
| `host_installation` | A clean installation, discovery and actual invocation on the named client and platform. |
| `live_integration` | A dated, authorized result for the specific service and environment. |

Read `validated` within the scope of that field. `unverified` means sufficient
evidence is missing. `not_applicable` identifies a scope the package excludes.
Structural validation accepts only the first two values. Check the package's
limitations before relying on a result.

## Verify a host installation

1. Record the revision, artifact digest, operating system and client version.
2. Install into an empty project using the documented client paths. Start a
   fresh session and record which skills the client discovers.
3. Invoke a safe example with synthetic inputs. Compare the output and
   requested permissions with the documented CLI result. Keep a discovery-only
   result separate if the host never ran the skill.
4. Record rejection and recovery cases, remove only test-owned files and repeat
   in a fresh installation. Include skips and missing prerequisites.
5. Follow the [verification playbook](plugin-verification.md) for the full
   maturity review, including independent replay and approval.

## Archived workers and laboratory results

The lab engine, authenticated worker and live dispatch interfaces have been
[retired](decisions/0002-lab-engine-retirement.md). The
[former execution guide](AUTHENTICATED_EXECUTION.md) and
[expansion acceptance record](EXPANSION_ACCEPTANCE.md) describe earlier
revisions. Preserve their source identifiers when reading historical reports.
An old approval or receipt cannot authorize a new operation. Use the current
[maintenance checks](MAINTENANCE.md) for offline changes.

## Expansion formats and runtime boundaries

Check the [supported representations](ARTIFACT_ASSESSMENTS.md#supported-representations)
before preparing a local artifact. For example, use Terraform plan JSON or
rendered Kubernetes manifests. Omit credentials and raw Terraform state.
A result covers the supported fields of the supplied records. It cannot
establish the current state of a live deployment.

See [portable expansion](PORTABLE_EXPANSION.md) for the files shipped with
each export. Optional parsers need separate verification. In particular,
the EVTX parser is a checkout extra and is absent from portable exports.
The [migration notes](EXPANSION_MIGRATION.md) describe earlier versions.
