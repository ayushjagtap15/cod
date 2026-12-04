package com.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.entities.AppUser;
import com.service.IUserService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/auth")
public class UserController {

    @Autowired
    private IUserService userService;

    @PostMapping("/register")
    public ResponseEntity<AppUser> registerUser(
            @Valid @RequestBody AppUser user) {

        AppUser registeredUser = userService.registerUser(user);

        registeredUser.setPassword(null);

        return new ResponseEntity<>(
                registeredUser,
                HttpStatus.CREATED
        );
    }
}