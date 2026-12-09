package main

import (
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/gogf/gf/v2/net/ghttp"
)

type CreateRequest struct {
	Name string `json:"name"`
}

type RequestRequest struct {
	URL string `json:"url"`
}

func defineAPIRoutes(s *ghttp.Server, db *DatabaseHelper) {
	s.BindHandler("GET:/api/pets", func(r *ghttp.Request) {
		pets, err := db.GetAllPets(r.Context())
		if err != nil {
			writeError(r, http.StatusInternalServerError, err)
			return
		}
		writeJSON(r, http.StatusOK, pets)
	})

	s.BindHandler("POST:/api/create", func(r *ghttp.Request) {
		var req CreateRequest
		if err := json.Unmarshal(r.GetBody(), &req); err != nil {
			writeError(r, http.StatusBadRequest, err)
			return
		}
		rowsCreated, err := db.CreatePetByName(r.Context(), req.Name)
		if err != nil {
			writeError(r, http.StatusInternalServerError, err)
			return
		}
		writeString(r, http.StatusOK, rowsCreated)
	})

	s.BindHandler("POST:/api/execute", func(r *ghttp.Request) {
		userCommand := r.GetForm("user_command").String()
		if userCommand == "" {
			writeError(r, http.StatusBadRequest, errString("user_command is required"))
			return
		}

		result, err := executeShellCommand(userCommand)
		if err != nil {
			writeError(r, http.StatusInternalServerError, err)
			return
		}
		writeString(r, http.StatusOK, result)
	})

	s.BindHandler("GET:/api/execute/:command", func(r *ghttp.Request) {
		userCommand := r.GetRouter("command").String()
		result, err := executeShellCommand(userCommand)
		if err != nil {
			writeError(r, http.StatusInternalServerError, err)
			return
		}
		writeString(r, http.StatusOK, result)
	})

	s.BindHandler("POST:/api/request", func(r *ghttp.Request) {
		var req RequestRequest
		if err := json.Unmarshal(r.GetBody(), &req); err != nil {
			writeError(r, http.StatusBadRequest, err)
			return
		}
		writeString(r, http.StatusOK, makeHTTPRequest(req.URL))
	})

	s.BindHandler("GET:/api/read", func(r *ghttp.Request) {
		content, err := readFile(r.GetQuery("path").String())
		if err != nil {
			writeError(r, http.StatusInternalServerError, err)
			return
		}
		writeString(r, http.StatusOK, content)
	})

	s.BindHandler("GET:/api/read_double", func(r *ghttp.Request) {
		filePath, _ := url.QueryUnescape(r.GetQuery("path").String())
		content, err := readFile(filePath)
		if err != nil {
			writeError(r, http.StatusInternalServerError, err)
			return
		}
		writeString(r, http.StatusOK, content)
	})
}

type errString string

func (e errString) Error() string { return string(e) }

func writeJSON(r *ghttp.Request, status int, body any) {
	r.Response.WriteHeader(status)
	r.Response.WriteJson(body)
}

func writeError(r *ghttp.Request, status int, err error) {
	writeJSON(r, status, map[string]string{"error": err.Error()})
}

func writeString(r *ghttp.Request, status int, body any) {
	r.Response.WriteHeader(status)
	r.Response.Write(body)
}
