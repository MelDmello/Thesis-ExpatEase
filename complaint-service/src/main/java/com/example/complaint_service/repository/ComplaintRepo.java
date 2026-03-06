package com.example.complaint_service.repository;

import org.springframework.data.mongodb.repository.MongoRepository;

import com.example.complaint_service.model.Complaint;

import java.util.List;

public interface ComplaintRepo extends MongoRepository<Complaint, String> {
    List<Complaint> findBySubmittedBy(String submittedBy);
}
