package main

import (
	"log"
	"os"

	"github.com/AikidoSec/firewall-go/zen"
	"github.com/gogf/gf/v2/net/ghttp"
)

var db *DatabaseHelper

func main() {
	err := zen.Protect()
	if err != nil {
		log.Fatal(err)
	}

	db = NewDatabaseHelper()

	s := ghttp.GetServer()
	s.SetAddr(":" + os.Getenv("PORT"))
	s.BindMiddlewareDefault(ZenMiddleware)

	defineStaticRoutes(s)
	defineAPIRoutes(s, db)

	s.Run()
}
