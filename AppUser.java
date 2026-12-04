package com.entities;
 
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
 
@Entity
@Table(name = "app_user")
public class AppUser {
	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;
 
	@NotBlank
	@Column(unique = true, nullable = false)
	private String username;
 
	@NotBlank
	@Size(min = 6)
	private String password;
 
	@NotBlank
	private String role;
 
	@NotBlank
	private String fullName;
 
	@NotBlank
	@Email
	private String email;
 
	@Pattern(regexp = "^[6-9][0-9]{9}$")
	private String contactNumber;
 
	public Long getId() {
		return id;
	}
 
	public void setId(Long id) {
		this.id = id;
	}
 
	public String getUsername() {
		return username;
	}
 
	public void setUsername(String username) {
		this.username = username;
	}
 
	public String getPassword() {
		return password;
	}
 
	public void setPassword(String password) {
		this.password = password;
	}
 
	public String getRole() {
		return role;
	}
 
	public void setRole(String role) {
		this.role = role;
	}
 
	public String getFullName() {
		return fullName;
	}
 
	public void setFullName(String fullName) {
		this.fullName = fullName;
	}
 
	public String getEmail() {
		return email;
	}
 
	public void setEmail(String email) {
		this.email = email;
	}
 
	public String getContactNumber() {
		return contactNumber;
	}
 
	public void setContactNumber(String contactNumber) {
		this.contactNumber = contactNumber;
	}
 
	public AppUser() {
 
	}
 
	public AppUser(Long id, @NotBlank String username, @NotBlank @Size(min = 6) String password, @NotBlank String role,
			@NotBlank String fullName, @NotBlank @Email String email,
			@Pattern(regexp = "^[6-9][0-9]{9}$") String contactNumber) {
		this.id = id;
		this.username = username;
		this.password = password;
		this.role = role;
		this.fullName = fullName;
		this.email = email;
		this.contactNumber = contactNumber;
	}
 
}