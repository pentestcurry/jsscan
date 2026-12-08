#!/bin/bash
cd /mnt/d/Project_workspace/JS_SCANNER || exit 1
cargo test -p jsscan-runner --lib judge >> judge-test.log 2>&1
echo "TEST_EXIT=$?" >> judge-test.log
cargo test -p jsscan-server --lib judge >> judge-test.log 2>&1
echo "TEST2_EXIT=$?" >> judge-test.log
