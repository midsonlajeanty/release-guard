package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func getAccount(c *gin.Context) {
	row := db.QueryRow("SELECT name FROM accounts WHERE id = $1", c.Param("id"))
	var name string
	if err := row.Scan(&name); err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, gin.H{"name": name})
}
