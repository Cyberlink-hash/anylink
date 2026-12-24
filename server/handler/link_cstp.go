package handler

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/bjdgyc/anylink/base"
	"github.com/bjdgyc/anylink/dbdata"
	"github.com/bjdgyc/anylink/pkg/utils"
	"github.com/bjdgyc/anylink/sessdata"
)

// Read exactly one frame, leaving subsequent frames in the buffered reader.
func readCSTPFrame(r io.Reader, buf []byte) (int, error) {
	const header = sessdata.CSTPHeaderSize
	if len(buf) < header {
		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(r, buf[:header]); err != nil {
		return 0, err
	}
	end := header + int(binary.BigEndian.Uint16(buf[4:6]))
	if string(buf[:4]) != "STF\x01" || end > len(buf) {
		return 0, errors.New("invalid CSTP frame")
	}
	_, err := io.ReadFull(r, buf[header:end])
	return end, err
}

func LinkCstp(conn net.Conn, bufRW *bufio.ReadWriter, cSess *sessdata.ConnSession) {
	base.Debug("LinkCstp connect ip:", cSess.IpAddr, "user:", cSess.Username, "rip:", conn.RemoteAddr())
	defer func() {
		base.Debug("LinkCstp return", cSess.Username, cSess.IpAddr)
		_ = conn.Close()
		cSess.Close()
	}()

	var (
		err       error
		n         int
		dead      = time.Second * time.Duration(cSess.CstpDpd+5)
		idle      = int64(base.Cfg.IdleTimeout)
		checkIdle = base.Cfg.IdleTimeout > 0
		lastTime  int64
	)

	go cstpWrite(conn, bufRW, cSess)

	for {

		// 设置超时限制
		err = conn.SetReadDeadline(utils.NowSec().Add(dead))
		if err != nil {
			base.Error("SetDeadline: ", cSess.Username, cSess.IpAddr, err)
			return
		}
		// hdata := make([]byte, BufferSize)
		pl := getPayload()
		n, err = readCSTPFrame(bufRW, pl.Data)
		if err != nil {
			putPayload(pl)
			base.Warn("read hdata: ", cSess.Username, cSess.IpAddr, err)
			return
		}

		pl.Data = pl.Data[:n]
		// 限流设置
		err = cSess.RateLimit(n, true)
		if err != nil {
			base.Error(err)
		}

		switch pl.Data[6] {
		case 0x07: // KEEPALIVE
			putPayload(pl)
			base.Trace("recv LinkCstp Keepalive", cSess.Username, cSess.IpAddr, conn.RemoteAddr())
			// 判断超时时间
			if checkIdle {
				lastTime = cSess.LastDataTime.Load()
				if lastTime < (utils.NowSec().Unix() - idle) {
					base.Warn("IdleTimeout", cSess.Username, cSess.IpAddr, conn.RemoteAddr(), "lastTime", lastTime)
					sessdata.CloseSess(cSess.Sess.Token, dbdata.UserIdleTimeout)
					return
				}
			}
			continue
		case 0x05: // DISCONNECT
			putPayload(pl)
			cSess.UserLogoutCode = dbdata.UserLogoutClient
			base.Info("DISCONNECT", cSess.Username, cSess.IpAddr, conn.RemoteAddr(), n)
			sessdata.CloseSess(cSess.Sess.Token, dbdata.UserLogoutClient)
			return
		case 0x03: // DPD-REQ
			base.Trace("recv LinkCstp DPD-REQ", cSess.Username, cSess.IpAddr, conn.RemoteAddr(), n, pl.Data[:n])
			pl.PType = 0x04
			if payloadOutCstp(cSess, pl) {
				return
			}
			continue
		case 0x04:
			putPayload(pl)
			base.Trace("recv LinkCstp DPD-RESP", cSess.Username, cSess.IpAddr, conn.RemoteAddr())
			continue
		case 0x08: // decompress
			if cSess.CstpPickCmp == nil {
				putPayload(pl)
				continue
			}
			dst := getByteFull()
			nn, err := cSess.CstpPickCmp.Uncompress(pl.Data[sessdata.CSTPHeaderSize:], *dst)
			if err != nil || nn < 0 || nn > BufferSize-sessdata.CSTPHeaderSize {
				putByte(dst)
				putPayload(pl)
				base.Error("cstp decompress error", err, nn)
				continue
			}
			pl.Data = pl.Data[:nn]
			copy(pl.Data, (*dst)[:nn])
			putByte(dst)
		case 0x00: // DATA
			pl.Data = append(pl.Data[:0], pl.Data[sessdata.CSTPHeaderSize:]...)
		default:
			putPayload(pl)
			continue
		}
		if payloadIn(cSess, pl) {
			return
		}
	}
}

func cstpWrite(conn net.Conn, bufRW *bufio.ReadWriter, cSess *sessdata.ConnSession) {
	defer func() {
		base.Debug("cstpWrite return", cSess.Username, cSess.IpAddr)
		_ = conn.Close()
		cSess.Close()
	}()

	var (
		err error
		n   int
		pl  *sessdata.Payload
	)

	for {
		select {
		case pl = <-cSess.PayloadOutCstp:
		case <-cSess.CloseChan:
			return
		}

		if pl.LType != sessdata.LTypeIPData {
			putPayload(pl)
			continue
		}

		if pl.PType == 0x00 {
			isCompress := false
			if cSess.CstpPickCmp != nil && len(pl.Data) > base.Cfg.NoCompressLimit {
				dst := getByteFull()
				size, err := cSess.CstpPickCmp.Compress(pl.Data, (*dst)[sessdata.CSTPHeaderSize:])
				if err == nil && size < len(pl.Data) {
					copy((*dst)[:sessdata.CSTPHeaderSize], plHeader)
					binary.BigEndian.PutUint16((*dst)[4:6], uint16(size))
					(*dst)[6] = 0x08
					pl.Data = append(pl.Data[:0], (*dst)[:size+sessdata.CSTPHeaderSize]...)
					isCompress = true
				}
				putByte(dst)
			}
			if !isCompress {
				// 获取数据长度
				l := len(pl.Data)
				if l+sessdata.CSTPHeaderSize > cap(pl.Data) {
					putPayload(pl)
					continue
				}
				// 先扩容 +8
				pl.Data = pl.Data[:l+sessdata.CSTPHeaderSize]
				// 数据后移
				copy(pl.Data[sessdata.CSTPHeaderSize:], pl.Data)
				// 添加头信息
				copy(pl.Data[:sessdata.CSTPHeaderSize], plHeader)
				// 更新头长度
				binary.BigEndian.PutUint16(pl.Data[4:6], uint16(l))
			}
		} else {
			pl.Data = append(pl.Data[:0], plHeader...)
			// 设置头类型
			pl.Data[6] = pl.PType
		}

		n, err = conn.Write(pl.Data)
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
