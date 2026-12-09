package main

import (
	"github.com/gogf/gf/v2/net/ghttp"
)

func defineStaticRoutes(s *ghttp.Server) {
	pages := map[string]string{
		"/":              "html/index.html",
		"/pages/execute": "html/execute_command.html",
		"/pages/create":  "html/create.html",
		"/pages/request": "html/request.html",
		"/pages/read":    "html/read_file.html",
	}
	for route, file := range pages {
		s.BindHandler("GET:"+route, func(r *ghttp.Request) {
			r.Response.ServeFile(file)
		})
	}
}
