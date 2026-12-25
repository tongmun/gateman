// tm-sync는 OpenSSH가 강제 실행하는 동기화 전용 셸이다.
// 인자·환경에서 대상이나 명령을 읽지 않는다. 목록과 응답은 기록하지 않는다.
package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	if os.Getuid() == 0 || len(os.Args) != 3 || os.Args[1] != "-c" || os.Args[2] != "sync" || os.Getenv("SSH_ORIGINAL_COMMAND") != "" {
		os.Exit(1)
	}
	time.AfterFunc(6*time.Second, func() { os.Exit(1) })
	r := bufio.NewReader(io.LimitReader(os.Stdin, 1<<20))
	line, err := r.ReadBytes('\n')
	if err != nil || r.Buffered() != 0 {
		os.Exit(1)
	}
	c, err := net.DialTimeout("unix", "/sync/bastion.sock", time.Second)
	if err != nil {
		os.Exit(1)
	}
	defer c.Close()
	if _, err = io.Copy(c, bytes.NewReader(line)); err != nil {
		os.Exit(1)
	}
	reply, err := bufio.NewReader(io.LimitReader(c, 128)).ReadBytes('\n')
	if err != nil {
		os.Exit(1)
	}
	if _, err = os.Stdout.Write(reply); err != nil {
		os.Exit(1)
	}
}
