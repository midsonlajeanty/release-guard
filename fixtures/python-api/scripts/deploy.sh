#!/bin/sh
TARGET=$1
cd $TARGET
rm -rf $BUILD_DIR/*
echo "deployed to" $TARGET
