# Test data

Fixtures of the extract plugin tests, all benign: small 7z archives, the embedded
`reference.7z`, a bzip2 file, an LZ4 file (`test.lz4`) and disk images. The 7z archives below were built with
the embedded 7-Zip (`7zzs`, 25.01) to exercise the real extractor on tricky member
names; they contain only short text members.

| File | Content | SHA256 |
| --- | --- | --- |
| wildcard.7z | members named `*`, `?` and `normal.txt` | 8595cf847fc33d18b09735d5a6a8c5a2e74cbba09e61fddae90a14c73ccbf88a |
| lf.7z | `a<LF>b.txt` and `plain.txt` | 25516accbc03bfe9c14c5fa064326c4f1a81316e537eeb414dce429429fa5bf5 |
| cr.7z | `c<CR>d.txt` and `plain.txt` | d667781ac7f9b81d6c56a6a7ebe8bbd832cbbce0ae813e4c15b93621a9ad17d4 |
| esc.7z | `e<ESC>[31mf.txt` and `plain.txt` | 4d904cbc47269d9eee399627c730641ad18875bb6c9a55fe07f8ca026ccff713 |
| twin.7z | `evil<LF>.exe` and `evil_.exe`, which 7-Zip shows with the same name | 3b1c7e8645abecb578d9561cddda3d273025e56da638b3732841457838d61e37 |
| trailing.7z | wildcard.7z followed by 22 bytes of garbage | 8357204c5fc2a1c420e9d534cdb59152a63810672dd0bdd553902022995134fe |
| test.lz4 | one LZ4 frame (64 KiB blocks, content checksum) of a 9000-byte benign member (content sha256 5dc1cd2593633394f225b7071c3296d499e9392c90c83c562fd00cc6b60d8059), from connector-manager-test `samples/file/archive/` | c24c9203d6e10bd3df7c64199e3ad756788afee8116250aa8e1261570b731b10 |

## reference.7z (embedded in the plugin)

Unlike the files above, `reference.7z` is embedded in the extract plugin
(`binary.go`) and extracted by the real 7-Zip at every start: it is the proof of
the 7-Zip version. It must stay a benign archive of three tiny members followed
by trailing bytes.

| Property | Value |
| --- | --- |
| Members | `a.txt` ("A"), `evil_.exe` ("E"), and a member named `evil<LF>.exe` ("HIDDEN") that 7-Zip 25.01 lists as `evil_.exe` too |
| Trailing data | 28 bytes (`TAIL-BYTES-AFTER-THE-ARCHIVE`) appended after the 7z container |
| Built with | 7-Zip (z) 25.01, `-mx0` (stored) |
| Expected | 3 members of 8 bytes in total, a `Tail Size = 28`, 2 files extracted out of 3 announced |
| SHA256 | d32b3e9ef58f734c883455717ed5d8420a70452a4d78f799290eb9a13d4b0c9f |

To rebuild it:

```sh
mkdir src && cd src
printf A > a.txt; printf E > evil_.exe; printf HIDDEN > $'evil\n.exe'
7zzs a -mx0 ../reference.7z a.txt evil_.exe $'evil\n.exe'
cd .. && printf 'TAIL-BYTES-AFTER-THE-ARCHIVE' >> reference.7z
sha256sum reference.7z
```

## sample.bz2

A bzip2 of 70 bytes (`sample.txt`: "honest data " repeated 500 times), written by 7-Zip 25.01
with `7zzs a -tbzip2 sample.bz2 sample.txt`. Its listing gives no size and no packed size: it
is not a bomb. sha256 `4842129ee828247b99ba7c1920fae13441a016b72053acfa868c96aed5a836fb`.

## test.vhd.gz

A real disk image, gzip-compressed (`gzip -9 -n`) because the VHD is 2 MiB of
mostly empty space. The tests unpack it in a stream, bounded by its size, into
a temporary directory and check the hash of the unpacked file before use.

| Property | Value |
| --- | --- |
| Origin | the VHD of the e2e sample `samples/file/archive/test.vhd` (connector-manager-test); dynamic VHD whose footer names qemu as creator application, version field 5.3 |
| Disk | 1 079 296 bytes, holding a 1 MiB ext4 followed by 30 720 bytes of zeros |
| Members | `test1` (10 000 bytes), `folder/test2` (11 000), `folder/test3` (12 000) |
| 7-Zip 25.01 | opens the VHD (level 1), then `Ext` (level 2) with `Tail Size = 30720` |
| SHA256 of `test.vhd` (2 100 224 bytes) | 78898e3d4848ed344a3f2897f88be0b7cf7f69707aac0759b4afb02232f88f7a |
| SHA256 of `test.vhd.gz` (3 432 bytes) | 41493e97fc3d4ab268ceaaa21e959f4229bbf75e1c4a973e7d4c90676ad062ad |

To rebuild it from the VHD: `gzip -9 -n -c test.vhd > test.vhd.gz`.

## Disk images converted by qemu-img

Made once with `qemu-img` 10.0.13 from `test.vhd` (no `qemu-img` is called by the
tests), gzip-compressed (`gzip -9 -n`) and unpacked in a stream like `test.vhd.gz`.
`payload.bin` is 4 096 random bytes (sha256 f9558b0d4b43a029c003c399859b438ae2be890802564470d5e291fb8ab603d0);
it is not stored: the `.gz` files below are the reference.

`appended.*`: `cat test.vhd payload.bin > raw` then `qemu-img convert -f raw -O <format> raw appended.<ext>`.
7-Zip 25.01 opens the container, then the VHD with `Tail Size = 4096` (23552 for
vpc), then the ext4: the tail of the VHD is data appended to a file. Expected:
rejected as an anomaly.

`clean.*`: `qemu-img convert -f vpc -O <format> test.vhd clean.<ext>`: the disk of
`test.vhd` alone, with its multi-line descriptor comment. Expected: extracted, 3
members, no anomaly.

| File | Unpacked size | SHA256 of the unpacked file | SHA256 of the .gz | .gz size |
| --- | --- | --- | --- | --- |
| appended.vdi.gz | 2098176 | 8ba4b42468f18904e069512a1a5d378e52c57f6ad3456191b9ea6846225c0f4a | a077eeda07b28602957faadb815953ed01ebd61f677cc4c03d1058c3ced2f521 | 8222 |
| appended.vpc.gz | 4197888 | 8ba8cc2fcdbc4ba5b58652b638e7aaee1affdbd1e106c2bff211ccb810239631 | fde009eaf3fc2c3dc63ac42dd2ba30a492a6d5b0b2d09091171458f5a7924f7b | 10290 |
| appended.qcow2.gz | 524288 | d69934eb34c89ce2adffabcc2432e57d6f774041e2ca3e56f77c409d156e8699 | 6e318d9f8baaf6da3afd64d6f7d6b9107886e6055d545c41ad018eb7827cd0d6 | 6579 |
| appended.vmdk.gz | 262144 | d65e6300401c6b823c3d016de529c73eac56a2c584d89139ee19b357d1246f03 | f8637a7737301b5fdda4fdfaf621928426a879e5868ccfc3f1ba0f1289eaa0a9 | 6426 |
| clean.vdi.gz | 1049600 | 96962808f5d81f5002f03031d6354693501ac55e98fcf6ccb742fcef5bfb58fc | 20c16483f47970db964600f8c1a7f38f41cebc3f6042f8eb8976383ca886a200 | 2350 |
| clean.vmdk.gz | 196608 | 0486c0eb65335068fd1dd56d3d671d4ffa561331e77f93d082352f141a82652f | 956bd2fd04ab9976bfc6a1940f5b189dbba2d81746b2750dafc48e542058b46f | 1733 |

## VMDK samples of connector-manager-test (T90b)

Benign samples of `samples/file/archive/`, `gzip -9n`, unzipped by the tests.

| File | Content | Unzipped size | SHA256 of the unzipped file |
| --- | --- | --- | --- |
| test.vmdk.gz | monolithicSparse VMDK, 3 members (`test1`, `folder/test2`, `folder/test3`) | 196608 | 8ee3da99062f6d4e74d4dcaddb981fc617be1d7b86c0d009424f4f4d69ac2047 |
| streamOptimized.vmdk.gz | `test_streamOptimized.vmdk`, streamOptimized VMDK (compressed grains) | 132096 | 340cbd5a793fb4b6f5b0efff0296dfe1ceec1407d15aa23fb79c98df80e5b7ce |
