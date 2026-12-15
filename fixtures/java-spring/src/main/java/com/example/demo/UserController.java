package com.example.demo;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    private final Connection connection;

    public UserController(Connection connection) {
        this.connection = connection;
    }

    @GetMapping("/users")
    public String user(@RequestParam String id) throws Exception {
        Statement statement = connection.createStatement();
        ResultSet rs = statement.executeQuery("SELECT name FROM users WHERE id = " + id);
        return rs.next() ? rs.getString(1) : "";
    }

    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "sent";
    }

    public Object restore(InputStream input) throws Exception {
        return new ObjectInputStream(input).readObject();
    }

    protected void configure(HttpSecurity http) throws Exception {
        http.csrf().disable();
    }

    public void audit(String event) {
        try {
            connection.createStatement().execute("INSERT INTO audit VALUES ('x')");
        } catch (Exception e) {}
    }

    public void refund(String orderId) {
        throw new UnsupportedOperationException();
    }
}
