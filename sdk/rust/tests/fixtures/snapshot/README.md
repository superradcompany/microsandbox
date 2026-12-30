# Encrypted snapshot fixture

`age-0.11-v0.8.5.msb` was exported by the released macOS ARM64 `msb` v0.8.5 binary, which uses age 0.11.5. The archive contains a disk-only snapshot of Alpine with `old-archive-data` in `/archive-marker`. The paired identity was generated for this fixture and is public test data.

The fixture was exported with the uppercase form of the public recipient.

```sh
msb create alpine:3.22 --name source-old --cpus 1 --memory 256M
msb exec source-old -- sh -c 'printf old-archive-data >/archive-marker; sync'
msb snapshot create old-backup --sandbox source-old --name saved
msb snapshot export old-backup --recipient "$UPPERCASE_TEST_RECIPIENT" --output age-0.11-v0.8.5.msb
msb remove --force source-old
```
