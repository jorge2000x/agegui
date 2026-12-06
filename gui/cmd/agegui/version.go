package main

import "runtime"

func goRuntimeVersion() string {
	return runtime.Version()[len("go"):]
}
