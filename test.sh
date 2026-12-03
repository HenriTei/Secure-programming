#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
mkdir -p out/tests
javac -Xlint:all -d out/tests src/*.java src/tests/*.java
java -cp out/tests FileHandlingTest
java -cp out/tests DeleteTest
java -cp out/tests LoggingTest