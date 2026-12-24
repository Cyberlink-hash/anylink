package handler

import (
	"encoding/binary"
	"net"

	"github.com/bjdgyc/anylink/base"
	"github.com/bjdgyc/anylink/pkg/utils"
	"github.com/bjdgyc/anylink/sessdata"
)

func validTunnelSource(data []byte, assigned net.IP) bool {
	if len(data) < 20 || data[0]>>4 != 4 {
		return false
	}
	header := int(data[0]&15) * 4
	size := int(binary.BigEndian.Uint16(data[2:4]))
	return header >= 20 && header <= size && size == len(data) && assigned.Equal(net.IP(data[12:16]))
}

func payloadIn(cSess *sessdata.ConnSession, pl *sessdata.Payload) bool {
	ipData := pl.LType == sessdata.LTypeIPData && pl.PType == 0x00
	if ipData {
		if !validTunnelSource(pl.Data, cSess.IpAddr) {
			putPayload(pl)
			return false
		}
		// 进行Acl规则判断
		check := checkLinkAcl(cSess.Group, pl, cSess.NetworkPolicies, cSess.NetworkPolicyRules)
		if !check {
			putPayload(pl)
			return false
		}
	}

	if !cSess.SendInbound(pl) {
		putPayload(pl)
		return true
	}
	if ipData {
		cSess.LastDataTime.Store(utils.NowSec().Unix())
	}
	return false
}

func putPayloadInBefore(cSess *sessdata.ConnSession, pl *sessdata.Payload) {
	// 异步审计日志
	if base.Cfg.AuditInterval >= 0 {
		auditPayload.Add(cSess.Username, pl)
		return
	}
	putPayload(pl)
}

func payloadOut(cSess *sessdata.ConnSession, pl *sessdata.Payload) bool {
	return sendTunnelData(cSess, cSess.GetDtlsSession(), pl)
}

func sendTunnelData(cSess *sessdata.ConnSession, ds *sessdata.DtlsSession, pl *sessdata.Payload) bool {
	// If DTLS closed during handoff, send this IP packet over CSTP.
	if ds != nil && ds.Send(pl) {
		return false
	}
	return payloadOutCstp(cSess, pl)
}

func payloadOutCstp(cSess *sessdata.ConnSession, pl *sessdata.Payload) bool {
	if !cSess.SendCSTP(pl) {
		putPayload(pl)
		return true
	}
	return false
}
