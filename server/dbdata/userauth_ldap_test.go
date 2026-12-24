package dbdata

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap"
	"github.com/stretchr/testify/assert"
)

func TestLDAPGroupMembershipEntryHelpers(t *testing.T) {
	ast := assert.New(t)
	userDN := "uid=dax,ou=people,dc=hotcoin,dc=biz"
	entry := &ldap.Entry{
		DN: "cn=vpn-users-market,ou=groups,dc=hotcoin,dc=biz",
		Attributes: []*ldap.EntryAttribute{
			{Name: "objectClass", Values: []string{"top", "groupOfUniqueNames"}},
			{Name: "uniqueMember", Values: []string{userDN}},
		},
	}

	ast.True(hasLDAPObjectClass(entry, "groupOfUniqueNames"))
	ast.True(hasLDAPAttributeValue(entry, "uniqueMember", userDN))
	ast.True(hasLDAPAttributeValue(entry, "uniqueMember", "UID=DAX,OU=PEOPLE,DC=HOTCOIN,DC=BIZ"))
	ast.False(hasLDAPObjectClass(entry, "groupOfNames"))
	ast.False(hasLDAPAttributeValue(entry, "member", userDN))
}

func TestLDAPMemberOfUnsupportedErrors(t *testing.T) {
	ast := assert.New(t)

	ast.True(isLDAPMemberOfUnsupported(ldap.NewError(ldap.LDAPResultUndefinedAttributeType, errors.New("memberOf"))))
	ast.True(isLDAPMemberOfUnsupported(ldap.NewError(ldap.LDAPResultUnwillingToPerform, errors.New("Unsupported user filter: memberOf"))))
	ast.True(isLDAPMemberOfUnsupported(errors.New("LDAP Result Code 53: Unsupported user filter memberOf")))
	ast.False(isLDAPMemberOfUnsupported(ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))))
}

func TestLDAPTransportCompatibility(t *testing.T) {
	legacy := AuthLdap{Addr: "ldap.example:389", Tls: true}
	cfg, err := legacy.tlsConfig()
	if err != nil || !cfg.InsecureSkipVerify {
		t.Fatal("legacy StartTLS changed", err)
	}
	secure := AuthLdap{Addr: "ldap.example:636", LDAPS: true, Verify: true}
	cfg, err = secure.tlsConfig()
	if err != nil || cfg.InsecureSkipVerify || cfg.ServerName != "ldap.example" {
		t.Fatal("invalid TLS settings", err)
	}
	secure.CACert = "invalid"
	if _, err := secure.tlsConfig(); err == nil {
		t.Fatal("invalid CA accepted")
	}
}
