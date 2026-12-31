# Release Process

This project uses
[go-semantic-release](https://github.com/go-semantic-release/semantic-release)
to automate version management and package releases.

## How It Works

When commits are pushed to the `main` branch, the GitHub Actions workflow
automatically:

1. Analyzes commit messages since the last release
2. Determines the next version number based on the changes
3. Generates release notes from commit messages
4. Creates a new Git tag
5. Publishes a GitHub release with generated changelog

## Commit Message Format

Semantic release uses the **Conventional Commits** specification to determine
version bumps:

### Format

```text
<type>(<scope>): <subject>

<body>

<footer>
```

### Types and Version Bumps

- **`fix:`** - Patches a bug (PATCH version bump: 1.0.0 → 1.0.1)
- **`feat:`** - Introduces a new feature (MINOR version bump: 1.0.0 → 1.1.0)
- **`BREAKING CHANGE:`** in footer or `!` after type - Breaking change (MAJOR
  version bump: 1.0.0 → 2.0.0)
- **`docs:`** - Documentation changes only (no version bump)
- **`chore:`** - Maintenance tasks (no version bump)
- **`test:`** - Adding or updating tests (no version bump)
- **`refactor:`** - Code changes that neither fix bugs nor add features (no
  version bump)
- **`perf:`** - Performance improvements (no version bump by default — only
  `fix:`, `feat:`, and breaking changes trigger releases)
- **`ci:`** - CI/CD changes (no version bump)
- **`build:`** - Build system changes (no version bump)
- **`style:`** - Code style changes (no version bump)

### Examples

#### Patch Release (1.0.0 → 1.0.1)

```text
fix: resolve nil pointer in ml_dsa_87 signature verification

The cryptoSignVerify function was not properly handling nil public keys,
causing a panic. This change adds proper validation.
```

```text
fix(crypto): correct byte order in key serialization
```

#### Minor Release (1.0.0 → 1.1.0)

```text
feat: add NewMLDSA87FromSecretKey function

This allows creating an MLDSA87 instance directly from a secret key
without requiring the original seed.
```

```text
feat(wallet): support for ML-DSA-87 wallet generation
```

#### Major Release (1.0.0 → 2.0.0)

Using `BREAKING CHANGE:` in the footer:

```text
feat: update to FIPS 204 final standard

BREAKING CHANGE: The ML-DSA-87 algorithm has been updated to comply
with the final FIPS 204 standard. Key formats and signatures from
previous versions are incompatible.
```

Using `!` after the type:

```text
feat!: rename package from qrllib to go-qrllib

The main package has been renamed to align with Go module naming
conventions. All import paths must be updated.
```

#### No Release

```text
docs: update README with installation instructions
```

```text
chore: update dependencies
```

```text
test: add integration tests for sphincsplus
```

```text
ci: add code coverage reporting
```

## Notable Behavioural Changes

This section logs behavioural changes that callers may notice between
releases, separate from the auto-generated changelog. Each entry should
also be reflected in the commit message that introduces it (with a
`BREAKING CHANGE:` footer where appropriate so semantic-release picks
it up).

### XMSS input limits and the RFC 8391 SHAKE OIDs

None of these changes the result of verifying or producing a QRL v1
signature (`w = 16`, any supported height and hash function).

- **`crypto/xmss/rfc8391` maps OIDs 7, 8 and 9 to `SHAKE_128`.**
  RFC 8391 §5.3 defines XMSS-SHAKE_10/16/20_256 over SHAKE128 with a
  32-byte output; earlier versions used `SHAKE_256`. `NewKeyPair` with
  one of these OIDs now derives a different key from the same expanded
  seed, `MarshalPublicKey` exports `SHAKE_128` trees under them and
  returns `ErrUnsupportedParameterSet` for `SHAKE_256` trees, and
  `Verify` accepts signatures from the RFC reference implementation.
  The SHA-2 OIDs (1–3) are unchanged. The sub-package is a bridge for
  the cross-implementation CI, which now exercises XMSS-SHAKE_10_256
  as well as XMSS-SHA2_10_256.
- **`rfc8391.Verify` enforces the OID's tree height.** A signature whose
  length is not the one the height fixes returns `false`.
- **`w = 16` is the only Winternitz parameter accepted.**
  `xmss.VerifyWithCustomWOTSParamW` returns `false`, and
  `xmss.GetHeightFromSigSize` returns `ErrUnsupportedParameterSet`, for
  any other value, including 4 and 256. No key could be generated at
  those widths.
- **Size limits.** The verifiers return `false` for a signature longer
  than `xmss.MaxSignatureSize` or a message longer than
  `xmss.MaxMessageSize` (2³² − 129 bytes); `XMSS.Sign` returns
  `ErrSigningFailed` wrapping the new `ErrMessageTooLong` for such a
  message without consuming a one-time index.

### ML-DSA-87 signing is now hedged by default

Public ML-DSA-87 signing — `MLDSA87.Sign`, `MLDSA87.SignAttached`,
`wallet/ml_dsa_87.Wallet.Sign`, and `crypto.Signer`-style
`CryptoSigner.Sign` — is now **hedged by default** as per FIPS 204 (the
recommended mode). Each call mixes fresh `crypto/rand` randomness into
the per-signature `RND_BYTES` value, so two calls with the same
`(key, ctx, message)` now produce **distinct** signatures. Both still
verify under the same public key — verification is unchanged and
existing verifiers, on-chain or off, are unaffected.

The previous deterministic-by-default mode is no longer the default,
but FIPS 204 deterministic mode (`rnd = 32 zero bytes`) remains
explicitly reachable via two equivalent public paths for protocols
that need it (RANDAO-style verifiable beacon contributions,
test-vector reproduction):

- `MLDSA87.SignDeterministic(ctx, msg)` — thin convenience helper
    that signs with `rnd = 0^32`. Recommended entry point when the
    deterministic property is itself a protocol requirement.
- `crypto.Signer.Sign(deterministicReader, …)` — useful when
    integrating with code that drives randomness through Go's
    `crypto.Signer` interface; pass an `io.Reader` returning 32
    deterministic bytes (e.g. `bytes.NewReader(make([]byte, 32))`).

Both paths route into the same internal entry point and produce
byte-identical signatures for byte-identical input.

The `MLDSA87.randomizedSigning bool` field was removed from the struct
(positional struct literals like `&MLDSA87{pk, sk, seed, false}` will
no longer compile — use the `New()` / `NewMLDSA87FromSeed()` /
`NewMLDSA87FromHexSeed()` constructors).

`crypto.Signer.Sign` now also honours its `rand io.Reader` parameter
(previously discarded): if non-nil, RND_BYTES are read from the
caller-supplied source; if nil, `crypto/rand` is used.

## Release Workflow

### Automatic Releases

1. **Develop your changes** in a feature branch
2. **Create commits** following the conventional commit format
3. **Open a pull request** to `main`
4. **Merge the PR** - The release workflow triggers automatically
5. **New release is published** if there are releasable commits

### Manual Releases

**Do not create or push version tags manually.** go-semantic-release
derives the next version from existing GitHub *releases*, not tags, so a
manually pushed tag is silently adopted when the version counter later
reaches it — this is how the v0.2.0 release ended up pointing at code 80
commits older than its release notes describe (and module-proxy caching
makes that permanent). If a release must be forced, land a conventional
`fix:`/`feat:` commit and let the workflow cut it.

## Version Numbers

This project follows [Semantic Versioning](https://semver.org/):

- **MAJOR** version: Incompatible API changes
- **MINOR** version: New functionality in a backward compatible manner  
- **PATCH** version: Backward compatible bug fixes

### Pre-1.0.0 Versions

During initial development (0.x.y versions):

- **MINOR** version: Breaking changes (`feat!:` / `BREAKING CHANGE:`) *and* new
  features (`feat:`) — the two are indistinguishable in the version number below
  1.0.0
- **PATCH** version: Bug fixes (`fix:`) only

The workflow is configured with `allow-initial-development-versions: true` to
handle this correctly.

## Changelog

The changelog is automatically generated in the GitHub release notes based on
commit messages. To get well-formatted release notes:

- Write clear, descriptive commit messages
- Use the appropriate commit type
- Include relevant details in the commit body
- Reference issues with `#123` or `fixes #123`

## Configuration Files

- **`.github/workflows/release.yml`** - GitHub Actions workflow
- **`.releaserc.json`** - Semantic release configuration

## Skipping Releases

To skip the release process for a commit, add `[skip ci]` or `[ci skip]` to the
commit message:

```text
docs: update contributing guidelines [skip ci]
```

## Best Practices

1. **Atomic commits**: Each commit should represent a single logical change
2. **Descriptive subjects**: Keep under 72 characters, use imperative mood
3. **Detailed bodies**: Explain the what and why, not the how
4. **Reference issues**: Link to relevant GitHub issues
5. **Breaking changes**: Always document in the footer with `BREAKING CHANGE:`
6. **Scope usage**: Use consistent scopes like `(crypto)`, `(wallet)`, `(xmss)`
   for clarity

## Troubleshooting

### No release was created

- Check that commits follow the conventional format
- Verify that commit types warrant a release (`fix:`, `feat:`, or `BREAKING
  CHANGE:`)
- Review the GitHub Actions logs for errors

### Wrong version bump

- Review commit messages - ensure types are correct
- For breaking changes, verify `BREAKING CHANGE:` is in the footer or `!` is
  used
- Check that the base branch is correct

### Release failed

- Verify the `GITHUB_TOKEN` has sufficient permissions
- Check that the workflow has write access to contents
- Review the Actions logs for specific error messages

## Resources

- [Conventional Commits Specification](https://www.conventionalcommits.org/)
- [Semantic Versioning](https://semver.org/)
- [go-semantic-release Documentation](https://go-semantic-release.xyz/)
- [GitHub Actions Documentation](https://docs.github.com/en/actions)
