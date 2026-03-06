package com.example.complaint_service;

import java.time.LocalDateTime;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.example.complaint_service.model.Complaint;
import com.example.complaint_service.repository.ComplaintRepo;

/**
 * Service layer for complaint operations.
 *
 * Kept intentionally small:
 * - read operations delegate to {@link ComplaintRepo}
 * - moderator reply updates a handful of fields and persists the record
 */
@Service
public class ComplaintService {


    @Autowired
    private ComplaintRepo repo;


    public List<Complaint> findAll() {
        return repo.findAll();
    }

    /**
     * Attach a moderator response to an existing complaint.
     *
     * @param id        complaint id in MongoDB
     * @param moderator username from the authenticated principal
     * @param text      reply body from the moderator form
     * @return updated and persisted complaint
     */
    public Complaint reply(String id, String moderator, String text) {
        // Fail fast when id points nowhere; controller can surface a 4xx/5xx page.
        Complaint c = repo.findById(id).orElseThrow(() -> new RuntimeException("Not found"));

        // Store moderator reply metadata.
        c.setResponseText(text);
        c.setRespondedBy(moderator);
        c.setRespondedAt(LocalDateTime.now());

        // Simple lifecycle flag; views can branch on this value.
        c.setStatus("RESPONDED");

        return repo.save(c);
    }
}
