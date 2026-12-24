package handler

import (
	"net"
	"time"

	"github.com/bjdgyc/anylink/base"
	"github.com/bjdgyc/anylink/dbdata"
	"github.com/bjdgyc/anylink/pkg/utils"
	"github.com/bjdgyc/anylink/sessdata"
)

func LinkDtls(conn net.Conn, cSess *sessdata.ConnSession) {
	base.Debug("LinkDtls connect ip:", cSess.IpAddr, "user:", cSess.Username, "udp-rip:", conn.RemoteAddr())
	sessdata.DeviceAccessMu.Lock()
	if !cSess.IsCurrent() || cSess.Sess.CheckDeviceAccess() != nil || dbdata.CheckUserEnabled(cSess.Username) != nil {
		sessdata.DeviceAccessMu.Unlock()
		_ = conn.Close()
		return
	}
	dSess := cSess.NewDtlsConn()
	sessdata.DeviceAccessMu.Unlock()
	if dSess == nil {
		// 创建失败，直接关闭链接
		_ = conn.Close()
		return
	}

	writerDone := make(chan struct{})
	defer func() {
		base.Debug("LinkDtls return", cSess.Username, cSess.IpAddr)
		_ = conn.Close()
		dSess.Close()
		<-writerDone
	}()

	var (
		err  error
		n    int
		dead = time.Duration(cSess.CstpDpd+5) * time.Second
	)

	go func() {
		defer close(writerDone)
		dtlsWrite(conn, dSess, cSess)
	}()

	for {
		err = conn.SetReadDeadline(utils.NowSec().Add(dead))
		if err != nil {
			base.Error("SetDeadline: ", cSess.Username, cSess.IpAddr, err)
			return
		}

		pl := getPayload()
		n, err = conn.Read(pl.Data)
		if err != nil {
			putPayload(pl)
			base.Warn("read hdata: ", cSess.Username, cSess.IpAddr, err)
			return
		}

		if n == 0 {
			putPayload(pl)
			continue
		}
		pl.Data = pl.Data[:n]
		// 限流设置
		err = cSess.RateLimit(n, true)
		if err != nil {
			base.Error(err)
		}

		switch pl.Data[0] {
		case 0x07: // KEEPALIVE
			putPayload(pl)
			base.Trace("recv LinkDtls Keepalive", cSess.Username, cSess.IpAddr, conn.RemoteAddr())
			continue
		case 0x05: // DISCONNECT
			putPayload(pl)
			cSess.MarkDTLSLogout(dSess)
			base.Info("DISCONNECT DTLS", cSess.Username, cSess.IpAddr, conn.RemoteAddr())
			return
		case 0x03: // DPD-REQ
			base.Trace("recv LinkDtls DPD-REQ", cSess.Username, cSess.IpAddr, conn.RemoteAddr(), n)
			pl.PType = 0x04
			if !dSess.Send(pl) {
				putPayload(pl)
				return
			}
			continue
		case 0x04:
			putPayload(pl)
			base.Trace("recv LinkDtls DPD-RESP", cSess.Username, cSess.IpAddr, conn.RemoteAddr())
			continue
		case 0x08: // decompress
			if cSess.DtlsPickCmp == nil {
				putPayload(pl)
				continue
			}
			dst := getByteFull()
			nn, err := cSess.DtlsPickCmp.Uncompress(pl.Data[1:], *dst)
			if err != nil || nn < 0 || nn > BufferSize-1 {
				putByte(dst)
				putPayload(pl)
				base.Error("dtls decompress error", err, nn)
				continue
			}
			pl.Data = pl.Data[:nn]
			copy(pl.Data, (*dst)[:nn])
			putByte(dst)
		case 0x00: // DATA
			pl.Data = append(pl.Data[:0], pl.Data[1:]...)
		default:
			putPayload(pl)
			continue
		}
		if payloadIn(cSess, pl) {
			return
		}

	}
}

func dtlsWrite(conn net.Conn, dSess *sessdata.DtlsSession, cSess *sessdata.ConnSession) {
	defer func() {
		base.Debug("dtlsWrite return", cSess.Username, cSess.IpAddr)
		_ = conn.Close()
		dSess.Close()
	}()

	var (
		pl *sessdata.Payload
	)

	for {
		// dtls优先推送数据
		select {
		case pl = <-dSess.PayloadOut:
		case <-dSess.CloseChan:
			return
		}

		if pl.LType != sessdata.LTypeIPData {
			putPayload(pl)
			continue
		}

		// header = []byte{payload.PType}
		if pl.PType == 0x00 { // data
			isCompress := false
			if cSess.DtlsPickCmp != nil && len(pl.Data) > base.Cfg.NoCompressLimit {
				dst := getByteFull()
				size, err := cSess.DtlsPickCmp.Compress(pl.Data, (*dst)[1:])
				if err == nil && size < len(pl.Data) {
					(*dst)[0] = 0x08
					pl.Data = append(pl.Data[:0], (*dst)[:size+1]...)
					isCompress = true
				}
				putByte(dst)
			}
			// 未压缩
			if !isCompress {
				// 获取数据长度
				l := len(pl.Data)
				// 先扩容 +1
				if l+1 > cap(pl.Data) {
					putPayload(pl)
					continue
				}
				pl.Data = pl.Data[:l+1]
				// 数据后移
				copy(pl.Data[1:], pl.Data)
				// 添加头信息
				pl.Data[0] = pl.PType
			}
		} else {
			// 设置头类型
			if pl.PType == 0x04 {
				pl.Data[0] = pl.PType
			} else {
				pl.Data = append(pl.Data[:0], pl.PType)
			}
		}
		n, err := conn.Write(pl.Data)
		putPayload(pl)
		if err != nil {
			base.Warn("write err", cSess.Username, cSess.IpAddr, err)
			return
		}

		// 限流设置
		err = cSess.RateLimit(n, false)
		if err != nil {
			base.Error(err)
		}
	}
}
