Feature: Post-deploy check provider catalogue
  As a system administrator
  I want to verify the provider catalogue endpoint is operational
  So that external account integration works correctly

  @AC1
  Scenario: Provider catalogue endpoint returns 200
    Given the production environment is deployed
    When I send a GET request to '/api/external-accounts/oauth2/providers'
    Then the response status code should be 200
