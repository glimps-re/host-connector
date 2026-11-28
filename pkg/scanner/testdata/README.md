# Test data

| File | Content | SHA256 |
| --- | --- | --- |
| test.dmg.gz | `gzip -9n` of `test.dmg`, a benign UDIF disk image (an HFS+ volume with one 9000-byte member `sample/test`, packed with the zlib blocks of the UDZO format), kept as `samples/file/archive/test.dmg` in connector-manager-test; added to connector-manager-test by commit dd0a984f (2026-01-20, "feat: add archive samples"); a benign test sample. Generating tool: not recorded (7-Zip 25.01 lists the volume as HFS+, UDIF version 4) | 12621c05f2702fa01d52ca2a90fd9b7e5b0fbc97df1a9f98fdc0d6732ec51e0c |
| test.dmg (once unzipped) | the image itself, 25291 bytes, ends with a 512-byte `koly` trailer (version 4); the tests check this hash | 8b1c9826cb50ca8d938f7d7b5c73a1060301c60d984d139318e1c9747a02ff64 |

`test.dmg.gz` is unzipped in memory by the tests (`compress/gzip`, bounded by
`io.LimitReader`), and also by the extract plugin tests.

## Archives the built-in extractor does not know (T90b)

Benign samples kept in `samples/file/archive/` of connector-manager-test, `gzip -9n`
of the file; the tests unzip them (`compress/gzip`, `io.LimitReader`) and check the
SHA256 of the unzipped file.

| File | Format | Unzipped size | SHA256 of the unzipped file |
| --- | --- | --- | --- |
| test.xar.gz | xar | 9477 | d658ed262d98a51967f3dc4c5fed5c15f5a665dba40a23f2ea475fdf44aa3740 |
| test.cab.gz | cab | 9073 | 17fcd0df41309ad92694aef72992fa147c0f31e9aa91ef1c1a3d175bfde085d5 |
| test.chm.gz | chm | 19664 | c328186f34eaf566878da29974a57e86da054e116401fb734fa9162f351734f2 |
| test.ova.gz | tar (an OVA) | 143360 | 69d8c7272ed52bae59ebf33e309b6dd1efafc9ae58c162207832badb88aa6458 |
| test.rpm.gz | rpm (xtractr fails on a hard link of its cpio, D-046) | 8259 | 06c4b29127673dc83292455be72810718b4851858367d6e9caa9de709bb0be30 |
