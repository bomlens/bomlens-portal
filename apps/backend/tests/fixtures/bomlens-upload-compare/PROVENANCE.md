# bomlens-upload-compare

`engine-original-bom.reduced.json` is `engine-original-bom.json` from the
`golden-upload-compare` artifact of golden-nightly run 51544067451
(BomLens 1.16.0 scanning `docker.io/library/traefik:v3.2.0`), reduced to the
scan target, the operating-system component, two file components, three apk
packages, the Go standard library and four Go modules, with the dependency
graph cut to those references and the image label properties removed. No
component was edited.
