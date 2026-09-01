package api

import (
	"log"
	"os"
	"os/exec"
)

func openBrowser(url string) {
	var err error
	switch os.Getenv("OS") { // Simple environment check, or check GOOS
	default:
		// macOS default open
		err = execCommand("open", url)
		if err != nil {
			// Linux default xdg-open
			err = execCommand("xdg-open", url)
		}
	}
	if err != nil {
		log.Printf("⚠️ Could not open default browser: %v. Please open %s manually.", err, url)
	}
}

func execCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	return cmd.Start()
}
