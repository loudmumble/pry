package targets

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// DockerManager manages Docker containers for isolated target testing.
// Uses the docker CLI (no Docker SDK, avoids CGO dependency).
type DockerManager struct {
	mu      sync.Mutex
	running map[string]*RunningTarget
}

// RunningTarget represents a Docker container under test.
type RunningTarget struct {
	ID          string
	ContainerID string
	Image       string
	Port        int
	BaseURL     string
	StartedAt   time.Time
}

// NewDockerManager creates a new Docker manager.
func NewDockerManager() *DockerManager {
	return &DockerManager{running: make(map[string]*RunningTarget)}
}

// IsAvailable checks if Docker is installed and accessible.
func (d *DockerManager) IsAvailable() bool {
	_, err := exec.LookPath("docker")
	return err == nil
}

// StartTarget starts a Docker container from the given image.
// Returns the running target with its assigned port and base URL.
func (d *DockerManager) StartTarget(ctx context.Context, image string) (*RunningTarget, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	id := fmt.Sprintf("pry-target-%d", time.Now().UnixNano()%1000000)

	// Pull the image first
	pullCmd := exec.CommandContext(ctx, "docker", "pull", image)
	if out, err := pullCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("docker pull %s: %w\n%s", image, err, string(out))
	}

	// Run with a random port mapping (host:0 → container:80)
	runCmd := exec.CommandContext(ctx, "docker", "run", "-d",
		"--name", id,
		"-p", "0:80",
		"--rm",
		image,
	)
	out, err := runCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("docker run: %w\n%s", err, string(out))
	}
	containerID := strings.TrimSpace(string(out))

	// Get the assigned host port
	portCmd := exec.CommandContext(ctx, "docker", "port", id, "80")
	portOut, err := portCmd.CombinedOutput()
	if err != nil {
		// Cleanup on failure
		exec.Command("docker", "stop", id).Run()
		return nil, fmt.Errorf("docker port: %w\n%s", err, string(portOut))
	}

	// Parse "0.0.0.0:12345" or ":::12345"
	portStr := strings.TrimSpace(string(portOut))
	parts := strings.Split(portStr, ":")
	port := 0
	if len(parts) > 0 {
		fmt.Sscanf(parts[len(parts)-1], "%d", &port)
	}

	shortID := containerID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	rt := &RunningTarget{
		ID:          id,
		ContainerID: shortID,
		Image:       image,
		Port:        port,
		BaseURL:     fmt.Sprintf("http://localhost:%d", port),
		StartedAt:   time.Now(),
	}
	d.running[id] = rt
	return rt, nil
}

// StopTarget stops and removes a running container.
func (d *DockerManager) StopTarget(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if _, ok := d.running[id]; !ok {
		return fmt.Errorf("target %s not found", id)
	}

	cmd := exec.Command("docker", "stop", id)
	cmd.Run() // best effort
	delete(d.running, id)
	return nil
}

// StopAll stops all running targets.
func (d *DockerManager) StopAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id := range d.running {
		exec.Command("docker", "stop", id).Run()
	}
	d.running = make(map[string]*RunningTarget)
}

// PlantCanary plants a file with a unique UUID at the given path inside a container.
// Returns the canary UUID for later verification.
func (d *DockerManager) PlantCanary(targetID, path string) (string, error) {
	d.mu.Lock()
	rt, ok := d.running[targetID]
	d.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("target %s not found", targetID)
	}

	canaryUUID := uuid.New().String()
	// The path is passed as an argument, never spliced into the shell text.
	cmd := exec.Command("docker", "exec", rt.ID, "sh", "-c", `printf '%s\n' "$1" > "$2"`, "sh", canaryUUID, path)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("plant canary: %w\n%s", err, string(out))
	}
	return canaryUUID, nil
}

// ExecInTarget runs a command inside a running container and returns stdout.
func (d *DockerManager) ExecInTarget(targetID, command string) (string, error) {
	d.mu.Lock()
	rt, ok := d.running[targetID]
	d.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("target %s not found", targetID)
	}

	cmd := exec.Command("docker", "exec", rt.ID, "sh", "-c", command)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("exec: %w\n%s", err, string(out))
	}
	return strings.TrimSpace(string(out)), nil
}

// ListRunning returns all currently running targets.
func (d *DockerManager) ListRunning() []*RunningTarget {
	d.mu.Lock()
	defer d.mu.Unlock()
	result := make([]*RunningTarget, 0, len(d.running))
	for _, rt := range d.running {
		result = append(result, rt)
	}
	return result
}
