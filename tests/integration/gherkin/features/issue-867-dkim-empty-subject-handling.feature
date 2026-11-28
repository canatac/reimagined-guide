@dkim @email
Feature: DKIM empty subject and body handling
  As the email API
  I want to handle empty subjects and bodies gracefully
  So that emails can be sent even when subject or body is missing

  @AC1
  Scenario: Empty or whitespace-only subject is replaced with default
    Given the email send request has an empty or whitespace-only subject
    When the request is processed by the send pipeline
    Then the DKIM service receives the subject as "(sans objet)"

  @AC2
  Scenario: Empty body is replaced with a single newline
    Given the email send request has an empty body
    When the request is processed by the send pipeline
    Then the DKIM service receives a non-empty text body containing a single newline
    And the DKIM service receives a non-empty html body containing a single newline

  @AC3
  Scenario: Non-empty subject and body are sent unchanged
    Given the email send request has a non-empty subject and a non-empty body
    When the request is processed by the send pipeline
    Then the DKIM service receives the subject and body exactly as provided

  @AC4
  Scenario: Integration test covers empty subject and body handling
    Given an integration test exists under tests/
    When the test runs the send pipeline with empty subject and body
    Then the test verifies the DKIM service receives "(sans objet)" for subject
    And the test verifies the DKIM service receives a single newline for text and html body