package com.example.translators_service.controller;

import com.example.translators_service.model.Translators;
import com.example.translators_service.model.TranslatorsApplyForm;
import com.example.translators_service.repository.TranslatorsRepo;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/*
 * SECURITY STATUS: COMPLETELY UNSECURED SERVICE
 *
 * This controller exposes all endpoints publicly.
 * There is:
 *  - No authentication
 *  - No authorization
 *  - No role-based access control
 *  - No CSRF protection
 *  - No input validation
 *  - No server-side enforcement of approval workflows
 *
 * The purpose of this design is to demonstrate insecure patterns
 * in contrast to secured microservices within the system.
 */

@Controller
@RequestMapping("/translators")
public class TranslatorsController {

    @Autowired
    private TranslatorsRepo repo;

    /*
     * Public debug endpoint.
     * No authentication required.
     * Anyone can verify service availability.
     */
    @GetMapping("/ping")
    @ResponseBody
    public String ping() {
        return "OK - TranslatorsController loaded";
    }

    /*
     * Public portal page.
     * No access control applied.
     */
    @GetMapping
    public String portal() {
        return "translators_portal";
    }

    /*
     * PUBLIC SEARCH ENDPOINT (INTENTIONALLY INSECURE)
     *
     * - No authentication required.
     * - Directly exposes database search.
     * - Uses regex-based search without sanitization.
     * - Potential for abuse (ReDoS or large result scraping).
     */
    @GetMapping("/search")
    public String search(@RequestParam(value = "language", required = false) String language,
                         Model model) {

        List<Translators> results =
                (language == null || language.isBlank())
                        ? repo.findAll()
                        : repo.findByLanguageRegex(language); // unvalidated regex input

        model.addAttribute("translators", results);
        model.addAttribute("languages", commonLanguages());
        model.addAttribute("selectedLanguage", language == null ? "" : language);

        return "translators_search";
    }

    /*
     * Public application form.
     * Anyone can access and submit data.
     */
    @GetMapping("/apply")
    public String applyForm(Model model) {
        model.addAttribute("app", new TranslatorsApplyForm());
        return "translators_apply";
    }

    /*
     * PUBLIC SUBMISSION ENDPOINT (INTENTIONALLY INSECURE)
     *
     * - No authentication.
     * - No validation.
     * - No CSRF token enforcement.
     * - Trusts user-controlled fields such as "submittedBy".
     * - Immediately persists to database.
     * - No backend verification of applicant identity.
     */
    @PostMapping("/apply")
    public String applySubmit(@ModelAttribute("app") TranslatorsApplyForm form,
                              RedirectAttributes ra) {

        Translators t = new Translators();
        t.setFullName(form.getFullName());
        t.setQualifications(form.getQualifications());
        t.setAddress(form.getAddress());
        t.setContactEmail(form.getContactEmail());
        t.setContactPhone(form.getContactPhone());
        t.setLanguages(parseCsv(form.getLanguagesCsv()));
        t.setStatus("PENDING");

        // TRUSTING CLIENT INPUT — SECURITY FLAW
        t.setSubmittedBy(form.getSubmittedBy());

        t.setSubmittedAt(Instant.now());

        repo.save(t);

        ra.addFlashAttribute("successMessage",
                "Application submitted (appears immediately due to missing approval enforcement).");

        return "redirect:/translators/apply";
    }

    /*
     * MODERATOR VIEW (NO PROTECTION)
     *
     * - No role check.
     * - No authentication.
     * - Any user can access pending applications.
     * - Sensitive internal workflow exposed publicly.
     */
    @GetMapping("/requests")
    public String requests(Model model) {
        model.addAttribute("pending", repo.findByStatus("PENDING"));
        return "translators_requests";
    }

    /*
     * APPROVAL ENDPOINT (CRITICAL SECURITY FLAW)
     *
     * - No authentication.
     * - No authorization.
     * - Anyone can approve applications.
     * - reviewedBy field is user-controlled.
     * - No audit integrity enforcement.
     */
    @PostMapping("/{id}/approve")
    public String approve(@PathVariable String id,
                          @RequestParam(required = false) String reviewedBy) {

        repo.findById(id).ifPresent(t -> {
            t.setStatus("APPROVED");
            t.setReviewedBy(reviewedBy); // forged identity possible
            t.setReviewedAt(Instant.now());
            repo.save(t);
        });

        return "redirect:/translators/requests";
    }

    /*
     * REJECTION ENDPOINT (CRITICAL SECURITY FLAW)
     *
     * Same issues as approval:
     * - No role verification
     * - No identity validation
     * - Client controls reviewer name
     */
    @PostMapping("/{id}/reject")
    public String reject(@PathVariable String id,
                         @RequestParam(required = false) String reviewedBy) {

        repo.findById(id).ifPresent(t -> {
            t.setStatus("REJECTED");
            t.setReviewedBy(reviewedBy);
            t.setReviewedAt(Instant.now());
            repo.save(t);
        });

        return "redirect:/translators/requests";
    }

    /*
     * Helper method for CSV parsing.
     * No validation of allowed language values.
     */
    private static List<String> parseCsv(String csv) {
        if (csv == null) return List.of();
        return Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(s -> !s.isBlank())
                .distinct()
                .collect(Collectors.toList());
    }

    /*
     * Static language list.
     * Purely UI-level constraint.
     * No backend enforcement.
     */
    private static List<String> commonLanguages() {
        return List.of("English", "German", "Hindi", "Spanish",
                       "French", "Italian", "Arabic", "Turkish");
    }
}
