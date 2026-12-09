package models

import (
	"github.com/beego/beego/v2/client/orm"
)

// ExternalUser is an integrator credential. The plain-text password is deliberately not mapped
// (Notion 999, PR 5): only the token route reads it, and only to alert on a refusal it would have
// accepted (MatchTokenLogin), so step 1e can empty it and the contract step drop it without
// breaking GetExternalUser or the login.
type ExternalUser struct {
	Id         int64  `orm:"auto"`
	Name      string `orm:"size(30)"`
	Username   string `orm:"size(50)"`
	Token   string `orm:"size(100)"`
}

type ExternalUserSchool struct {
	SchoolId         int64  `orm:"auto"`
	ExternalUserId         int64  
}

func init() {
	orm.RegisterModel(new(ExternalUser))
}
func GetExternalUser(token string) (v *ExternalUser, err error) {
	o := orm.NewOrm()
	v = &ExternalUser{Token: token}
	if err = o.Read(v, "Token"); err == nil {
		return v, nil
	}
	return nil, err
}

// GetExternalUserByID reads a credential by id (the refresh route mints with the apps' own).
func GetExternalUserByID(id int64) (*ExternalUser, error) {
	v := &ExternalUser{Id: id}
	if err := orm.NewOrm().Read(v); err != nil {
		return nil, err
	}
	return v, nil
}

func GetExternalUserSchool(id int64) (v *ExternalUserSchool, err error) {
	o := orm.NewOrm()
	v = &ExternalUserSchool{ExternalUserId: id}
	if err = o.Read(v, "ExternalUserId"); err == nil {
		return v, nil
	}
	return nil, err
}