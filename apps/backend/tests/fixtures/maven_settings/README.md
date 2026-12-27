# Maven settings errors

`errors.txt` is what Apache Maven 3.8.7 (the version in the worker image)
printed for settings files with test values, one line per file, with
`mvn -B -s <file> help:help` and no network. Every file had the same server
entry; only the password element differed. The last two lines are warnings about
another element.

`other_errors.txt` is what Maven 3.10.0 (the version in the engine's Java image)
and 4.0.0-rc-7 printed, also with test values and no network, for the files the
engine takes and for `toolchains.xml`: `mvn -B -o -X -s <file> validate`, with
`-t <file>` or `-Dsettings.security=<file>`. Lines that hold no part of a value
are left out. `pom_errors.txt` is the same for a broken `pom.xml`.
