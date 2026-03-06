package com.example.translators_service.repository;

import com.example.translators_service.model.Translators;
import org.springframework.data.mongodb.repository.MongoRepository;
import org.springframework.data.mongodb.repository.Query;

import java.util.List;

public interface TranslatorsRepo extends MongoRepository<Translators, String> {

    // Case-insensitive match inside the languages array.
    @Query("{ 'languages': { $regex: ?0, $options: 'i' } }")
    List<Translators> findByLanguageRegex(String language);

    List<Translators> findByStatus(String status);
}
