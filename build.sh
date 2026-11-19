#!/bin/sh

export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
export BUILD_VERSION=1.0.0

rm -rf gen
make clean
make
