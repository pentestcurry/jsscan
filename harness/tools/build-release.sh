#!/bin/bash
# Detached-friendly release build: logs to build-release.log, ends with BUILD_EXIT.
cd /mnt/d/Project_workspace/JS_SCANNER || exit 1
cargo build --release -p jsscan-server >> build-release.log 2>&1
echo "BUILD_EXIT=$?" >> build-release.log
