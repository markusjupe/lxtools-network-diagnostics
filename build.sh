#!/bin/bash
# Builds the iApps LX RPM: build/lxtools-network-diagnostics-<version>-<release>.noarch.rpm
set -euo pipefail
cd "$(dirname "$0")"
MAIN=$(pwd)
NAME=lxtools-network-diagnostics
VERSION=$(sed -n 's/^var VERSION = "\(.*\)";/\1/p' src/nodejs/netDiagWorker.js)
LIBVER=$(sed -n 's/^L.VERSION = "\(.*\)";/\1/p' src/presentation/lxtools-network-diagnostics-lib.js)
RELEASE=${RELEASE:-1}
[ "$VERSION" = "$LIBVER" ] || { echo "version mismatch: worker $VERSION, lib $LIBVER" >&2; exit 1; }

node --check src/nodejs/netDiagWorker.js
node --check src/presentation/lxtools-network-diagnostics-lib.js
node --check src/presentation/app.js
node test/unit.js
node test/worker-test.js

rm -rf build && mkdir -p build/rpmbuild
rpmbuild -bb \
  --define "main $MAIN" \
  --define "_topdir $MAIN/build/rpmbuild" \
  --define "_name $NAME" \
  --define "_version $VERSION" \
  --define "_release $RELEASE" \
  lxtools-network-diagnostics.spec > build/rpmbuild.log 2>&1 || { cat build/rpmbuild.log; exit 1; }
cp build/rpmbuild/RPMS/noarch/$NAME-$VERSION-$RELEASE.noarch.rpm build/
( cd build && sha256sum $NAME-$VERSION-$RELEASE.noarch.rpm > $NAME-$VERSION-$RELEASE.noarch.rpm.sha256 )
rm -rf build/rpmbuild
echo "built build/$NAME-$VERSION-$RELEASE.noarch.rpm"
