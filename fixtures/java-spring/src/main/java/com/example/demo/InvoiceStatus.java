package com.example.demo;

public class InvoiceStatus {
    private final String state;

    public InvoiceStatus(String state) {
        this.state = state;
    }

    public boolean paid(String expected) {
        return state == expected;
    }
}
