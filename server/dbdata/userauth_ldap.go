package dbdata

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap"
)

type AuthLdap struct {
	LDAPS       bool   `json:"ldaps"`
	Verify      bool   `json:"tls_verify"`
	CACert      string `json:"ca_cert"`
	Addr        string `json:"addr"`
	Tls         bool   `json:"tls"`
	BindName    string `json:"bind_name"`
	BindPwd     string `json:"bind_pwd"`
	BaseDn      string `json:"base_dn"`
	ObjectClass string `json:"object_class"`
	SearchAttr  string `json:"search_attr"`
	MemberOf    string `json:"member_of"`
}

func init() {
	authRegistry["ldap"] = reflect.TypeOf(AuthLdap{})
}

func (auth AuthLdap) checkData(authData map[string]interface{}) error {
	authType := authData["type"].(string)
	bodyBytes, err := json.Marshal(authData[authType])
	if err != nil {
		return errors.New("LDAP配置填写有误")
	}
	if err := json.Unmarshal(bodyBytes, &auth); err != nil {
		return err
	}
	if _, err := auth.tlsConfig(); err != nil {
		return err
	}
	// 支持域名和IP, 必须填写端口
	if !ValidateIpPort(auth.Addr) && !ValidateDomainPort(auth.Addr) {
		return errors.New("LDAP的服务器地址(含端口)填写有误")
	}
	if auth.BindName == "" {
		return errors.New("LDAP的管理员 DN不能为空")
	}
	if auth.BindPwd == "" {
		return errors.New("LDAP的管理员密码不能为空")
	}
	if auth.BaseDn == "" || !ValidateDN(auth.BaseDn) {
		return errors.New("LDAP的Base DN填写有误")
	}
	if auth.ObjectClass == "" {
		return errors.New("LDAP的用户对象类填写有误")
	}
	if auth.SearchAttr == "" {
		return errors.New("LDAP的用户唯一ID不能为空")
	}
	if auth.MemberOf != "" && !ValidateDN(auth.MemberOf) {
		return errors.New("LDAP的受限用户组填写有误")
	}
	return nil
}

func (auth AuthLdap) checkUser(name, pwd string, g *Group, ext map[string]interface{}) error {
	pl := len(pwd)
	if name == "" || pl < 1 {
		return fmt.Errorf("%s %s", name, "密码错误")
	}
	auth, err := auth.getLDAPAuth(g, name)
	if err != nil {
		return err
	}
	l, err := auth.bindLDAPAdmin(name)
	if err != nil {
		return err
	}
	defer l.Close()
	sr, err := auth.searchLDAPUserForLogin(l, name)
	if err != nil {
		return err
	}
	err = parseEntries(sr)
	if err != nil {
		return fmt.Errorf("LDAP %s 用户 %s", name, err.Error())
	}
	userDN := sr.Entries[0].DN
	err = l.Bind(userDN, pwd)
	if err != nil {
		return fmt.Errorf("%s LDAP 登入失败，请检查登入的账号或密码 %s", name, err.Error())
	}
	username := strings.TrimSpace(LDAPValue(sr.Entries[0], auth.SearchAttr))
	if username == "" {
		return errors.New("LDAP用户名为空")
	}
	if ext != nil {
		ext["ldap_username"] = username
	}
	return nil
}

func (auth AuthLdap) checkUserActiveInGroup(name string, g *Group) (bool, error) {
	if name == "" {
		return false, nil
	}
	auth, err := auth.getLDAPAuth(g, name)
	if err != nil {
		return false, err
	}
	l, err := auth.bindLDAPAdmin(name)
	if err != nil {
		return false, err
	}
	defer l.Close()
	sr, ok, err := auth.searchLDAPUserMembership(l, name)
	if err != nil || !ok {
		return ok, err
	}
	if err = parseEntries(sr); err != nil {
		return false, nil
	}
	return true, nil
}

func (auth AuthLdap) getLDAPAuth(g *Group, name string) (AuthLdap, error) {
	authType := g.Auth["type"].(string)
	if _, ok := g.Auth[authType]; !ok {
		return auth, fmt.Errorf("%s %s", name, "LDAP的ldap值不存在")
	}
	bodyBytes, err := json.Marshal(g.Auth[authType])
	if err != nil {
		return auth, fmt.Errorf("%s %s", name, "LDAP Marshal出现错误")
	}
	err = json.Unmarshal(bodyBytes, &auth)
	if err != nil {
		return auth, fmt.Errorf("%s %s", name, "LDAP Unmarshal出现错误")
	}
	return auth, nil
}

func (auth AuthLdap) tlsConfig() (*tls.Config, error) {
	if auth.LDAPS && auth.Tls {
		return nil, errors.New("LDAPS 和 StartTLS 只能选择一种")
	}
	if !auth.LDAPS && !auth.Tls && auth.Verify {
		return nil, errors.New("请先启用 LDAPS 或 StartTLS")
	}
	host, _, err := net.SplitHostPort(auth.Addr)
	if err != nil {
		return nil, errors.New("LDAP 服务器地址必须包含端口")
	}
	// Historical StartTLS settings omitted tls_verify.
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: !auth.Verify}
	if strings.TrimSpace(auth.CACert) != "" {
		if !auth.Verify {
			return nil, errors.New("配置 CA 时需开启证书校验")
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM([]byte(auth.CACert)) {
			return nil, errors.New("LDAP CA 证书必须为 PEM 格式")
		}
	}
	return cfg, nil
}

func (auth AuthLdap) bindLDAPAdmin(name string) (*ldap.Conn, error) {
	cfg, err := auth.tlsConfig()
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	var conn net.Conn
	if auth.LDAPS {
		conn, err = tls.DialWithDialer(dialer, "tcp", auth.Addr, cfg)
	} else {
		conn, err = dialer.Dial("tcp", auth.Addr)
	}
	if err != nil {
		return nil, fmt.Errorf("LDAP 连接失败: %w", err)
	}
	l := ldap.NewConn(conn, auth.LDAPS)
	l.Start()
	if auth.Tls {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if err = l.StartTLS(cfg); err != nil {
			l.Close()
			return nil, fmt.Errorf("LDAP StartTLS 失败: %w", err)
		}
		_ = conn.SetDeadline(time.Time{})
	}
	err = l.Bind(auth.BindName, auth.BindPwd)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("%s LDAP 管理员 DN或密码填写有误 %s", name, err.Error())
	}
	return l, nil
}

func (auth AuthLdap) searchLDAPUserForLogin(l *ldap.Conn, name string) (*ldap.SearchResult, error) {
	sr, ok, err := auth.searchLDAPUserMembership(l, name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("LDAP 找不到 %s 用户或用户不属于受限用户组, 请检查用户或LDAP配置参数", name)
	}
	return sr, nil
}

func (auth AuthLdap) searchLDAPUserMembership(l *ldap.Conn, name string) (*ldap.SearchResult, bool, error) {
	if auth.ObjectClass == "" {
		auth.ObjectClass = "person"
	}
	filterAttr := "(objectClass=" + auth.ObjectClass + ")"
	filterAttr += "(" + auth.SearchAttr + "=" + ldap.EscapeFilter(name) + ")"
	userFilterAttr := filterAttr
	if auth.MemberOf != "" {
		filterAttr += "(memberOf:=" + auth.MemberOf + ")"
	}
	searchRequest := ldap.NewSearchRequest(
		auth.BaseDn,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 3, false,
		fmt.Sprintf("(&%s)", filterAttr),
		[]string{},
		nil,
	)
	fallbackGroupMembership := false
	sr, err := l.Search(searchRequest)
	if err != nil {
		if auth.MemberOf == "" || !isLDAPMemberOfUnsupported(err) {
			return nil, false, fmt.Errorf("%s LDAP 查询失败 %s %s %s", name, auth.BaseDn, filterAttr, err.Error())
		}
		fallbackGroupMembership = true
		var ok bool
		sr, ok, err = auth.searchLDAPUser(l, name, userFilterAttr)
		if err != nil || !ok {
			return nil, ok, err
		}
	} else if len(sr.Entries) != 1 {
		if len(sr.Entries) == 0 {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("LDAP发现 %s 用户，存在多个账号", name)
	}
	userDN := sr.Entries[0].DN
	if fallbackGroupMembership {
		ok, err := auth.checkLDAPGroupMembership(l, name, userDN)
		if err != nil || !ok {
			return nil, ok, err
		}
	}
	return sr, true, nil
}

func (auth AuthLdap) searchLDAPUser(l *ldap.Conn, name, filterAttr string) (*ldap.SearchResult, bool, error) {
	searchRequest := ldap.NewSearchRequest(
		auth.BaseDn,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 3, false,
		fmt.Sprintf("(&%s)", filterAttr),
		[]string{},
		nil,
	)
	sr, err := l.Search(searchRequest)
	if err != nil {
		return nil, false, fmt.Errorf("%s LDAP 查询失败 %s %s %s", name, auth.BaseDn, filterAttr, err.Error())
	}
	if len(sr.Entries) != 1 {
		if len(sr.Entries) == 0 {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("LDAP发现 %s 用户，存在多个账号", name)
	}
	return sr, true, nil
}

func (auth AuthLdap) checkLDAPGroupMembership(l *ldap.Conn, name, userDN string) (bool, error) {
	searchRequest := ldap.NewSearchRequest(
		auth.MemberOf,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 3, false,
		"(objectClass=*)",
		[]string{"objectClass", "uniqueMember", "member"},
		nil,
	)
	sr, err := l.Search(searchRequest)
	if err != nil {
		return false, fmt.Errorf("%s LDAP 查询受限用户组失败 %s %s", name, auth.MemberOf, err.Error())
	}
	if len(sr.Entries) != 1 {
		return false, fmt.Errorf("%s LDAP 受限用户组不存在或不唯一 %s", name, auth.MemberOf)
	}
	entry := sr.Entries[0]
	if hasLDAPObjectClass(entry, "groupOfUniqueNames") && hasLDAPAttributeValue(entry, "uniqueMember", userDN) {
		return true, nil
	}
	if hasLDAPObjectClass(entry, "groupOfNames") && hasLDAPAttributeValue(entry, "member", userDN) {
		return true, nil
	}
	return false, nil
}

func isLDAPMemberOfUnsupported(err error) bool {
	if ldapErr, ok := err.(*ldap.Error); ok {
		switch ldapErr.ResultCode {
		case ldap.LDAPResultNoSuchAttribute,
			ldap.LDAPResultUndefinedAttributeType,
			ldap.LDAPResultInappropriateMatching,
			ldap.LDAPResultUnwillingToPerform,
			ldap.LDAPResultFilterError:
			return true
		}
	}
	errMsg := strings.ToLower(err.Error())
	return strings.Contains(errMsg, "memberof") &&
		(strings.Contains(errMsg, "unsupported") ||
			strings.Contains(errMsg, "no such attribute") ||
			strings.Contains(errMsg, "undefined attribute") ||
			strings.Contains(errMsg, "undefined attribute type"))
}

func hasLDAPObjectClass(entry *ldap.Entry, objectClass string) bool {
	for _, v := range entry.GetAttributeValues("objectClass") {
		if strings.EqualFold(v, objectClass) {
			return true
		}
	}
	return false
}

func hasLDAPAttributeValue(entry *ldap.Entry, attrName, want string) bool {
	for _, v := range entry.GetAttributeValues(attrName) {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

func parseEntries(sr *ldap.SearchResult) error {
	for _, attr := range sr.Entries[0].Attributes {
		switch attr.Name {
		case "shadowExpire":
			// -1 启用, 1 停用, >1 从1970-01-01至到期日的天数
			val, _ := strconv.ParseInt(attr.Values[0], 10, 64)
			if val == -1 {
				return nil
			}
			if val == 1 {
				return fmt.Errorf("账号已停用")
			}
			if val > 1 {
				expireTime := time.Unix(val*86400, 0)
				t := time.Date(expireTime.Year(), expireTime.Month(), expireTime.Day(), 23, 59, 59, 0, time.Local)
				if t.Before(time.Now()) {
					return fmt.Errorf("账号已过期(过期日期: %s)", t.Format("2006-01-02"))
				}
				return nil
			}
			return fmt.Errorf("账号shadowExpire值异常: %d", val)
		}
	}
	return nil
}

func ValidateDomainPort(addr string) bool {
	re := regexp.MustCompile(`^([a-zA-Z0-9][-a-zA-Z0-9]{0,62}\.)+[A-Za-z]{2,18}\:([0-9]|[1-9]\d{1,3}|[1-5]\d{4}|6[0-5]{2}[0-3][0-5])$`)
	return re.MatchString(addr)
}

func ValidateDN(dn string) bool {
	re := regexp.MustCompile(`^(?:(?:CN|cn|OU|ou|DC|dc)\=[^,'"]+,)*(?:CN|cn|OU|ou|DC|dc)\=[^,'"]+$`)
	return re.MatchString(dn)
}
