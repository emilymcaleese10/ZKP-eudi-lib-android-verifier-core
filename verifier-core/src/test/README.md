# verifier-core regression tests

These tests guard the verifier's behaviour while the library is changed for zero-knowledge age
verification. They were written against the **unchanged** library (Multipaz 0.93.0), where all
of them pass. Run them after every change; any failure means behaviour changed.

```sh
export JAVA_HOME=$(/usr/libexec/java_home -v 17) ANDROID_HOME=~/Library/Android/sdk

./gradlew :verifier-core:test                                            # everything, debug + release
./gradlew :verifier-core:testDebugUnitTest --tests '*.regression.*'      # regression suite only
./gradlew :verifier-core:testDebugUnitTest --tests '*AgeVerificationEndToEndTest'   # quick smoke test
```

Baselines (tests per variant, debug and release):

| Date | Multipaz | Tests | Failures | Notes |
|---|---|---|---|---|
| 2026-11-26 | 0.93.0 | 103 (32 existing + 71 regression) | 0 | Library code unchanged |
| 2026-11-26 | 0.101.0 | 104 | 0 | After the bump; +1 test for the 0.101 IACA country rule |

## How they work

Unlike the existing unit tests, which mock Multipaz, these run the **real** Multipaz request
generator, response parser and trust manager. Only the BLE/NFC transport (`VerificationHelper`)
is mocked.

The test data is built without Multipaz (`testsupport/`), so it is the same before and after the
upgrade:

| File | Purpose |
|---|---|
| `TestPki` | CA and document-signer certificates (JDK + BouncyCastle) |
| `MdocFixtures` | ISO 18013-5 DeviceResponses (upokecenter CBOR + JDK ECDSA), valid or with one chosen defect |
| `StatusListFixtures` | Signed `statuslist+jwt` tokens and an in-memory status-list server (Nimbus + Ktor MockEngine) |
| `TransferHarness` | Real `TransferManagerImpl` with a mocked transport |
| `RecordingLogger`, `CapturingTransferListener` | Capture library logs and transfer events (events can arrive asynchronously) |
| `DiagnosticsRule` | Per-test banner. On failure, writes a report (below) |

## Debugging a failure

Each failing test writes `verifier-core/build/test-diagnostics/<TestClass>/<test>.txt` with the
Multipaz version, the stack trace, every library and Multipaz log record, the transfer events,
and the CBOR of the request and response. The Gradle output also prints `[verifier-log]`,
`[transfer-event]` and `[multipaz-log]` lines next to each test. Comparing a report from before
and after a change shows where the behaviour changed.

## What each class covers, and the Multipaz 0.93 → 0.101 risk it guards

| Test class | Covers | 0.101 change it catches |
|---|---|---|
| `AgeVerificationEndToEndTest` | Request `age_over_18` → response → validity → trust → decision | Everything below, end to end |
| `DeviceRequestEncodingRegressionTest` | Encoded DeviceRequest structure, intent-to-retain, multi-doc | `addDocumentRequest` becomes `suspend` |
| `DeviceResponseParsingRegressionTest` | Claims and value types, validity, MSO dates, session close, logging | `parse()` becomes `suspend`; `setEphemeralReaderKey(AsymmetricKey)` |
| `DeviceResponseTamperingRegressionTest` | Changed values, bad signatures, replayed session, malformed responses | Parser now catches `Exception`, not `Throwable` |
| `DocumentTrustRegressionTest` | Trusted/untrusted CA, validity periods, providers, PEM loading | `TrustManagerLocal` removed; `TrustManager` is a class; `X509Cert(ByteString)` |
| `DocumentStatusRegressionTest` | Revocation via Token Status List, signer trust, expiry, errors | `X509CertChain.fromX5c`, `TrustManager`, `X509Cert` |
| `EngagementRegressionTest` | QR engagement, BLE disambiguation, connection and error events | Connection-method and transport API |
| `LoggingBridgeRegressionTest` | Multipaz logs reach the library logger; level filtering and splitting | `Logger.isDebugEnabled` defaults to `false` |
| `MdocFixturesSelfTest` | The fixtures themselves are ISO-shaped | (checks the test data, not the library) |

## What the 0.93 → 0.101 upgrade changed

The first run on 0.101 failed 2 tests, both in `DocumentTrustRegressionTest`. The trust decision
was unchanged, but expired and not-yet-valid certificates are now reported as
`X509CertChainValidationException.Expired`/`NotYetValid` with new wording. Those tests now
accept either version's wording.

Things to keep in mind:

- `EudiVerifier.Builder.build()` sets `org.multipaz.util.Logger.isDebugEnabled` from
  `config.logLevel` (0.101 defaults it to `false`). `LoggingBridgeRegressionTest` checks this.
- `TransferManagerImpl` calls the now-`suspend` parser and request generator inside
  `runBlocking`, so events stay synchronous. ZK proof verification is much heavier, so move that
  work onto a background dispatcher when it is added. `CapturingTransferListener` already
  tolerates asynchronous events.
- `DocumentTrustRegressionTest > document signer from another country…` pins that the new
  ISO 18013-5 2nd ed. IACA country/state checks are **not** applied (no `docType` is passed and
  trust points are not marked IACA).

## Known issues

- `DocumentTrustRegressionTest > KNOWN BUG - issuer info is empty…` pins an existing bug:
  `IssuerInfo` looks up `subject.components["CN"]`, but Multipaz keys components by OID, so issuer
  info is always empty. If the bug is fixed, update the expected value in that test.
