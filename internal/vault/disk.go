//go:build unix

package vault

import "github.com/Vasant18/whimsey/internal/statefs"

// step runs before and after every change to the disk. Tests replace it to stop
// a process at any one of them.
var step = func(string) error { return nil }

func writeFile(d *statefs.Dir, name string, data []byte) error {
	if err := step("write " + name); err != nil {
		return err
	}
	if err := d.WriteFile(name, data); err != nil {
		return err
	}
	return step("wrote " + name)
}

func removeName(d *statefs.Dir, name string) error {
	if err := step("remove " + name); err != nil {
		return err
	}
	if err := d.Remove(name); err != nil {
		return err
	}
	return step("removed " + name)
}

func subDir(d *statefs.Dir, name string) (*statefs.Dir, error) {
	if err := step("open " + name); err != nil {
		return nil, err
	}
	return d.Sub(name)
}

func removeTemporary(d *statefs.Dir) error {
	if err := step("remove temporary files"); err != nil {
		return err
	}
	_, err := d.RemoveTemporary()
	return err
}
