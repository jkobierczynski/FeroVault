# Checking the CA on macOS by hand

CI cannot check that macOS trusts the FeroVault CA. Since macOS 11, trusting
a root certificate needs an approval in a dialog, even as root, and a CI
runner has no user to give it. Apple's only unattended way is an MDM
configuration profile. So this check is done by hand on a Mac, once per
change to the macOS store code, and the result is noted in the pull request.

Status: not run yet. No Mac is available, so trust on macOS is unverified.

It takes a few minutes and needs Rust, Google Chrome and an administrator
account. It adds a test CA to the System keychain and removes it again.

```sh
git clone https://github.com/jkobierczynski/FeroVault && cd FeroVault
cargo build -p ferovault-ca --example ca-trust
bin=target/debug/examples/ca-trust
t=$(mktemp -d)

$bin init "$t/data" "$t/secret/ca.secret"
$bin os-verify "$t/data" "$t/secret/ca.secret" untrusted   # expect exit 0
$bin browser   "$t/data" "$t/secret/ca.secret" untrusted   # expect exit 0

sudo $bin install "$t/data/ca/ca.crt" system   # approve the dialog
$bin status    "$t/data/ca/ca.crt" system                  # "present in"
$bin os-verify "$t/data" "$t/secret/ca.secret" trusted     # expect exit 0
$bin browser   "$t/data" "$t/secret/ca.secret" trusted     # expect exit 0

sudo $bin remove "$t/data/ca/ca.crt" system    # approve again if asked
$bin os-verify "$t/data" "$t/secret/ca.secret" untrusted   # expect exit 0
$bin browser   "$t/data" "$t/secret/ca.secret" untrusted   # expect exit 0
```

Each command prints what it saw; exit status 1 means the expectation
failed. If you cancel the dialog, `install` must fail with "the
certificate is stored but not trusted" rather than report success; run
`remove` afterwards to clean up.
