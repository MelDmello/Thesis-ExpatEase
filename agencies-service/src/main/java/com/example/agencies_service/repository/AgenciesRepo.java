package com.example.agencies_service.repository;

import com.example.agencies_service.model.Agencies;
import org.springframework.data.mongodb.repository.MongoRepository;

public interface AgenciesRepo extends MongoRepository<Agencies, String> {
    Agencies findByAgencyNameIgnoreCase(String agencyName);
}
