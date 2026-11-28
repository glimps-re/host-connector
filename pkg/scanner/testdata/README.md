# Test data

| File | Content | SHA256 |
| --- | --- | --- |
| test.dmg.gz | `gzip -9n` of `test.dmg`, a benign UDIF disk image (an HFS+ volume with one 9000-byte member `sample/test`, packed with the zlib blocks of the UDZO format), kept as `samples/file/archive/test.dmg` in connector-manager-test; added to connector-manager-test by commit dd0a984f (2026-01-20, "feat: add archive samples"); a benign test sample. Generating tool: not recorded (7-Zip 25.01 lists the volume as HFS+, UDIF version 4) | 12621c05f2702fa01d52ca2a90fd9b7e5b0fbc97df1a9f98fdc0d6732ec51e0c |
| test.dmg (once unzipped) | the image itself, 25291 bytes, ends with a 512-byte `koly` trailer (version 4); the tests check this hash | 8b1c9826cb50ca8d938f7d7b5c73a1060301c60d984d139318e1c9747a02ff64 |

`test.dmg.gz` is unzipped in memory by the tests (`compress/gzip`, bounded by
`io.LimitReader`), and also by the extract plugin tests.
