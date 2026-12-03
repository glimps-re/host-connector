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

## Healthy archives of the built-in formats (T104b)

Written with the tools of the host (`tar`, `gzip -9n`, `bzip2 -9`, `xz -9`, `zstd`, `7z a`) and, for the
iso, with the image writer of github.com/Unpackerr/iso9660 (two members, `A.TXT` and `SUB/B.TXT`), from
two text members (`a.txt`, `sub/b.txt`) or one text file (`one.*`). Benign, generated for the guard
test `TestDefaultExtractor_healthySamplesOfEveryFormatAreNeverDamaged`; `sample.iso.gz` is the iso
under `gzip -9n`. The tar, cpio, rpm and zip samples are built in Go by the test.

| File | Format | SHA256 |
| --- | --- | --- |
| healthy/s.tgz | tar.gz | 13548cee13fb7e66921ec7ac5828c9ec0a395f18efec44491efb1ae6232b7293 |
| healthy/s.tbz2 | tar.bz2 | 7253546d540b7779ee319fe926bf569f3894fb4d839e151c879e4bbacfea0fe3 |
| healthy/s.txz | tar.xz | c29edcb057bb87481d6c63ae80aea2603478cc89910b14f68a99140ee7a928db |
| healthy/s.tzst | tar.zst | e7b0c8397ab87edd7b246bc77f53aaf526d78f61c397820db141beea49ba2ca3 |
| healthy/s.7z | 7z | df6961834ac03ddc090217e56cd69e77c3d308f47976742c17629a84b1ff7213 |
| healthy/one.gz | gzip | f706f5f6181222c4d2743a975e6dd876b7b5ebd187d03b7d610ca314765d5904 |
| healthy/one.bz2 | bzip2 | 2b57c1c8c4bdeda0928f5d20f37466c228daba84033ab2cab38ff8f81dcba7cf |
| healthy/one.xz | xz | 0d8213aca0e77e61a896a510bf4d39e04fc8173a568a914ee59d1228d9e29e66 |
| healthy/one.zst | zstd | a06398a5cf845dd7bea2c1c8dfbc1181b573a6a4ad25f7b7950f58cfbf909458 |
| healthy/sample.iso.gz | iso 9660 | ab52daeaf0e78451dc0c368448ae9257bc39193c468b4ad2d58d09845428f35f |
