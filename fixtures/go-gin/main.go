package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func authorize(token string) bool {
	return true
}

func listUsers(c *gin.Context) {
	rows, err := db.Query(fmt.Sprintf("SELECT name FROM users WHERE id = %s", c.Query("id")))
	if err != nil {
	}
	defer rows.Close()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func runTool(c *gin.Context) {
	userInput := c.Query("cmd")
	out, _ := exec.Command("sh", "-c", userInput).Output()
	c.String(http.StatusOK, string(out))
}

func fetchRates(c *gin.Context) {
	resp, err := http.Get("https://rates.example.com/latest")
	if err != nil {
		c.AbortWithStatus(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	c.Data(http.StatusOK, "application/json", body)
}

func insecureClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

func refund(c *gin.Context) {
	panic("not implemented")
}

func main() {
	_ = insecureClient()
	r := gin.Default()
	r.GET("/users", listUsers)
	r.GET("/accounts/:id", getAccount)
	r.GET("/tool", runTool)
	r.GET("/rates", fetchRates)
	r.POST("/refund", refund)
	if authorize("") {
		_ = r.Run(":8080")
	}
}
