package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// 本文件只保留 DNS 报文构造工具;实际的 DoH 查询在 ech.go 中通过 ECH 加密通道完成。

// buildDNSQuery 构造 A 记录查询报文。
func buildDNSQuery(name string) ([]byte, error) { return buildDNSQueryType(name, 1) }

// buildDNSQueryType 构造指定类型的 DNS 查询报文(RFC 1035)。
func buildDNSQueryType(name string, qtype uint16) ([]byte, error) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], 0x1234) // ID
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return nil, fmt.Errorf("doh: bad label %q", l)
		}
		buf = append(buf, byte(len(l)))
		buf = append(buf, l...)
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, 1) // QCLASS=IN
	return buf, nil
}

// buildDNSQueryFor 是 buildDNSQueryType 的便捷别名(测试用)。
func buildDNSQueryFor(name string, qtype uint16) []byte {
	b, _ := buildDNSQueryType(name, qtype)
	return b
}
