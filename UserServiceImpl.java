package com.service;
 
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
 
import com.entities.AppUser;
import com.repository.UserRepository;
 
@Service
public class UserServiceImpl implements IUserService {// implements IUserService
 
	// Provide necessary annotation
	@Autowired
	private UserRepository userRepository;
 
	// Provide necessary annotation
	@Autowired
	private PasswordEncoder passwordEncoder;
 
	@Override
	public AppUser registerUser(AppUser user) {
		if (userRepository.existsByUsername(user.getUsername())) {
			throw new RuntimeException("Username already exists");
		}
 
		String role = user.getRole();
 
		if (!role.startsWith("ROLE_")) {
			role = "ROLE_" + role;
		}
		if (!role.equals("ROLE_ADMIN") && !role.equals("ROLE_USER")) {
			throw new RuntimeException("Invalid role");
 
		}
		user.setRole(role);
		user.setPassword(passwordEncoder.encode(user.getPassword()));
		return userRepository.save(user);
	}
 
}