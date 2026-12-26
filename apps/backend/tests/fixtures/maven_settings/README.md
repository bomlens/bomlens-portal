# Maven settings errors

`errors.txt` is what Apache Maven 3.8.7 (the version in the worker image)
printed for settings files with test values, one line per file, with
`mvn -B -s <file> help:help` and no network. Every file had the same server
entry; only the password element differed. The last two lines are warnings about
another element.
