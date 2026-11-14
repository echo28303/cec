//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type syncControlJob struct {
	request  syncRequest
	peerUID  uint32
	deadline time.Time
	response chan syncResponse
}

// Exactly one worker may call native GetState/VerifyCommit. If an upstream
// operation outlives the client's deadline, that worker stays occupied until
// the operation really returns. Four client slots are bounded independently;
// timing out one of them never creates another verification worker.
type nativeSyncServer struct {
	control     *nativeSyncControl
	directory   *os.File
	listener    *net.UnixListener
	path        string
	socket      os.FileInfo
	jobs        chan syncControlJob
	done        chan struct{}
	acceptDone  chan struct{}
	once        sync.Once
	workers     sync.WaitGroup
	clients     sync.WaitGroup
	mu          sync.Mutex
	accepted    map[*net.UnixConn]struct{}
	closeErr    error
	storage     *nativeStorageRegistry
	storageJobs chan nativeStorageJob
	storageDone chan struct{}
}

func syncSocketIdentity(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeType != os.ModeSocket || info.Mode().Perm() != 0600 {
		return nil, errors.New("native sync socket type or mode refused")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return nil, errors.New("native sync socket owner refused")
	}
	return info, nil
}

// The logical socket path is <guard-directory>/sync-control.sock. Both sides
// access it through a no-follow opened directory descriptor and /proc/self/fd
// so legitimate long private run paths do not exceed Unix socket path limits.
// There is no caller-selected socket path or abstract global socket name.
func startNativeSyncServer(control *nativeSyncControl, g *guard, storage ...*nativeStorageRegistry) (*nativeSyncServer, error) {
	if control == nil || g == nil || control.closed.Load() || len(storage) > 1 {
		return nil, errors.New("native sync listener startup refused")
	}
	g.mu.Lock()
	nodeID, directoryName := g.id.NodeID, g.id.GuardDirectory
	if g.successor != nil {
		device, inode, err := lockIdentity(g.slotLease)
		if err != nil || device != g.successor.LeaseDevice || inode != g.successor.LeaseInode {
			g.mu.Unlock()
			return nil, errors.New("operational control slot lease refused")
		}
		nodeID, directoryName = g.successor.OriginalNodeID, g.successor.OriginalGuardDirectory
	}
	if g.closed || g.halted || g.bound == nil || g.directoryLock == nil || g.keyLock == nil ||
		g.bound.RunID != control.context.RunID || g.bound.CECConfigHash != control.context.CECConfigHash ||
		g.bound.GenesisSHA256 != control.context.GenesisSHA256 || nodeID != control.context.NodeID ||
		sameNamedFile(g.directoryLock) != nil || sameNamedFile(g.keyLock) != nil {
		g.mu.Unlock()
		return nil, errors.New("native sync owner lock refused")
	}
	g.mu.Unlock()
	if err := privateDir(directoryName); err != nil {
		return nil, errors.New("native sync private directory refused")
	}
	fd, err := syscall.Open(directoryName, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("native sync directory open failed")
	}
	directory := os.NewFile(uintptr(fd), directoryName)
	keep := false
	defer func() {
		if !keep {
			directory.Close()
		}
	}()
	opened, err := directory.Stat()
	named, namedErr := os.Lstat(directoryName)
	if err != nil || namedErr != nil || !os.SameFile(opened, named) || !opened.IsDir() || opened.Mode().Perm() != 0700 {
		return nil, errors.New("native sync directory identity changed")
	}
	path := filepath.Join("/proc/self/fd", strconv.Itoa(fd), syncControlSocketName)
	if _, err = os.Lstat(path); err == nil {
		// An exclusive retained owner/key lock is held above. A stale socket
		// from a stopped process is removable only after type/owner/inode
		// validation and a refused connection. Never unlink a live endpoint.
		old, identityErr := syncSocketIdentity(path)
		if identityErr != nil {
			return nil, identityErr
		}
		connection, connectErr := net.DialTimeout("unix", path, 100*time.Millisecond)
		if connectErr == nil {
			connection.Close()
			return nil, errors.New("native sync socket already active")
		}
		if !errors.Is(connectErr, syscall.ECONNREFUSED) {
			return nil, errors.New("native sync stale socket ambiguous")
		}
		now, identityErr := syncSocketIdentity(path)
		if identityErr != nil || !os.SameFile(old, now) || os.Remove(path) != nil {
			return nil, errors.New("native sync stale socket identity changed")
		}
	} else if !os.IsNotExist(err) {
		return nil, errors.New("native sync socket lookup failed")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errors.New("native sync listener failed")
	}
	// Close must not remove a replacement path. Cleanup below verifies the
	// exact inode. Accepted connections also need explicit closure.
	listener.SetUnlinkOnClose(false)
	if err = os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, errors.New("native sync socket mode failed")
	}
	socket, err := syncSocketIdentity(path)
	if err != nil {
		listener.Close()
		return nil, err
	}
	server := &nativeSyncServer{control: control, directory: directory, listener: listener, path: path, socket: socket,
		jobs: make(chan syncControlJob), done: make(chan struct{}), acceptDone: make(chan struct{}), accepted: make(map[*net.UnixConn]struct{}),
		storageJobs: make(chan nativeStorageJob), storageDone: make(chan struct{})}
	if len(storage) == 1 {
		server.storage = storage[0]
	}
	server.workers.Add(3)
	go server.verifyLoop()
	go server.acceptLoop()
	go server.storageLoop()
	keep = true
	return server, nil
}

func syncPeerUID(connection *net.UnixConn) (uint32, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return 0, errors.New("native sync peer identity unavailable")
	}
	var credential *syscall.Ucred
	var credentialErr error
	err = raw.Control(func(fd uintptr) {
		credential, credentialErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || credentialErr != nil || credential == nil || credential.Pid <= 0 {
		return 0, errors.New("native sync peer identity unavailable")
	}
	return credential.Uid, nil
}

func (server *nativeSyncServer) verifyLoop() {
	defer server.workers.Done()
	for {
		select {
		case <-server.done:
			return
		case job := <-server.jobs:
			response := server.control.evaluate(job.request, job.peerUID, job.deadline)
			job.response <- response // one buffered result, even if client timed out
		}
	}
}

func (server *nativeSyncServer) acceptLoop() {
	defer server.workers.Done()
	defer close(server.acceptDone)
	for {
		connection, err := server.listener.AcceptUnix()
		if err != nil {
			return
		}
		server.mu.Lock()
		if server.control.closed.Load() || len(server.accepted) >= syncMaxConnections {
			server.mu.Unlock()
			connection.Close()
			continue
		}
		server.accepted[connection] = struct{}{}
		server.clients.Add(1)
		server.mu.Unlock()
		go server.handle(connection)
	}
}

func (server *nativeSyncServer) handle(connection *net.UnixConn) {
	defer func() {
		connection.Close()
		server.mu.Lock()
		delete(server.accepted, connection)
		server.mu.Unlock()
		server.clients.Done()
	}()
	deadline := time.Now().Add(syncControlIOTimeout)
	if connection.SetDeadline(deadline) != nil {
		return
	}
	uid, err := syncPeerUID(connection)
	if err != nil || uid != server.control.ownerUID {
		return
	}
	raw, err := readSyncFrame(connection, syncMaxRequestBytes)
	if err != nil {
		return
	}
	if request, storageErr := decodeNativeStorageRequest(raw); storageErr == nil {
		server.handleStorage(connection, request, deadline)
		return
	}
	request, err := decodeSyncRequest(raw)
	if err != nil {
		return
	}
	job := syncControlJob{request: request, peerUID: uid, deadline: deadline, response: make(chan syncResponse, 1)}
	var response syncResponse
	select {
	case <-server.done:
		return
	case server.jobs <- job:
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case <-server.done:
			return
		case <-timer.C:
			return
		case response = <-job.response:
		}
	default:
		// No unbounded pending queue. Public identity fields are immutable;
		// do not take the busy verifier's mutex just to report saturation.
		response = syncResponse{Schema: syncControlSchema, syncContext: server.control.context, RequestID: request.RequestID,
			SessionNonce: server.control.nonce, ControlEpoch: strconv.FormatUint(server.control.epoch.Load(), 10),
			Outcome: "BUSY", Code: "VERIFIER_OCCUPIED", NativeHeight: "0", SignerReason: "UNAVAILABLE"}
	}
	if !time.Now().Before(deadline) {
		return
	}
	encoded, err := json.Marshal(response)
	if err == nil {
		_ = writeSyncFrame(connection, encoded, syncMaxResponseBytes)
	}
}

// Quiesce rejects new tickets and closes accepted sockets, then waits for the
// storage Stats reader so it cannot race native DB close. It does not wait for
// the separate state/verification worker; server.Wait does that later. The
// launcher's bounded lifecycle watchdog encompasses both waits, native Stop,
// guard close and exec, and the guard stays open until verification has ended.
func (server *nativeSyncServer) Quiesce() error {
	server.once.Do(func() {
		server.control.closed.Store(true)
		close(server.done)
		if err := server.listener.Close(); err != nil {
			server.closeErr = errors.New("native sync listener close failed")
		}
		server.mu.Lock()
		for connection := range server.accepted {
			_ = connection.Close()
		}
		server.mu.Unlock()
		// A Stats read cannot race Node.Stop's DB close. The unchanged native
		// lifecycle watchdog bounds this wait; a client timeout never spawns
		// a replacement reader. Status/restart verification remains separate.
		<-server.storageDone
		current, err := syncSocketIdentity(server.path)
		if err != nil || !os.SameFile(server.socket, current) {
			server.closeErr = errors.New("native sync socket cleanup identity changed")
		} else if os.Remove(server.path) != nil {
			server.closeErr = errors.New("native sync socket cleanup failed")
		}
		if err = server.directory.Close(); err != nil && server.closeErr == nil {
			server.closeErr = errors.New("native sync directory close failed")
		}
	})
	return server.closeErr
}

func (server *nativeSyncServer) Wait() {
	server.workers.Wait() // accept loop is gone before clients.Wait can run
	server.clients.Wait()
}
