package com.example.agencies_service.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "agencies")
public class Agencies {
	
	@Id
    private String id;

    private String agencyName;
    private String agencyDescription;
    private String agencyContact;
    
	public String getId() {
		return id;
	}
	
	public void setId(String id) {
		this.id = id;
	}
	
	public String getAgencyName() {
		return agencyName;
	}
	
	public void setAgencyName(String agencyName) {
		this.agencyName = agencyName;
	}
	
	public String getAgencyDescription() {
		return agencyDescription;
	}
	
	public void setAgencyDescription(String agencyDescription) {
		this.agencyDescription = agencyDescription;
	}
	
	public String getAgencyContact() {
		return agencyContact;
	}
	
	public void setAgencyContact(String agencyContact) {
		this.agencyContact = agencyContact;
	}
      
	
}

