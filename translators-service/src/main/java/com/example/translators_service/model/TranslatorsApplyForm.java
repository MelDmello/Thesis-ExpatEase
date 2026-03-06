package com.example.translators_service.model;

public class TranslatorsApplyForm {
	private String fullName;
	private String languagesCsv;
	private String qualifications;
	private String address;
	private String contactEmail;
	private String contactPhone;

	// insecure demo: user can type anything here
	private String submittedBy;

	public String getFullName() {
		return fullName;
	}

	public void setFullName(String fullName) {
		this.fullName = fullName;
	}

	public String getLanguagesCsv() {
		return languagesCsv;
	}

	public void setLanguagesCsv(String languagesCsv) {
		this.languagesCsv = languagesCsv;
	}

	public String getQualifications() {
		return qualifications;
	}

	public void setQualifications(String qualifications) {
		this.qualifications = qualifications;
	}

	public String getAddress() {
		return address;
	}

	public void setAddress(String address) {
		this.address = address;
	}

	public String getContactEmail() {
		return contactEmail;
	}

	public void setContactEmail(String contactEmail) {
		this.contactEmail = contactEmail;
	}

	public String getContactPhone() {
		return contactPhone;
	}

	public void setContactPhone(String contactPhone) {
		this.contactPhone = contactPhone;
	}

	public String getSubmittedBy() {
		return submittedBy;
	}

	public void setSubmittedBy(String submittedBy) {
		this.submittedBy = submittedBy;
	}
}
