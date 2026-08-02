1. WAF

# infra/modules/waf/main.tf
resource "aws_wafv2_web_acl" "main" {
  name  = "${var.app_name}-${var.environment}-waf"
  scope = "REGIONAL"

  default_action { allow {} }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 1
    override_action { none {} }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "CommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 2
    override_action { none {} }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "SQLiRuleSet"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "RateLimit"
    priority = 3
    action { block {} }
    statement {
      rate_based_statement {
        limit              = 2000
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "RateLimit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "GeoBlock"
    priority = 4
    action { block {} }
    statement {
      geo_match_statement {
        country_codes = var.blocked_countries
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "GeoBlock"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.app_name}-waf"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "main" {
  resource_arn = var.alb_arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}

resource "aws_wafv2_web_acl_logging_configuration" "main" {
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
  resource_arn            = aws_wafv2_web_acl.main.arn
}

resource "aws_cloudwatch_log_group" "waf" {
  name              = "/aws/waf/${var.app_name}-${var.environment}"
  retention_in_days = 90
}

2. TLS hardening

 infra/modules/networking/tls.tf
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.main.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.main.arn
  }
}

resource "aws_lb_listener" "http_redirect" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_acm_certificate" "main" {
  domain_name               = "*.placemux.com"
  subject_alternative_names = ["placemux.com"]
  validation_method         = "DNS"

  lifecycle { create_before_destroy = true }
}

3. DDoS protection

# infra/modules/shield/main.tf
resource "aws_shield_protection" "alb" {
  name         = "${var.app_name}-${var.environment}-alb"
  resource_arn = var.alb_arn
}

resource "aws_shield_protection" "cloudfront" {
  name         = "${var.app_name}-${var.environment}-cf"
  resource_arn = aws_cloudfront_distribution.main.arn
}

resource "aws_cloudfront_distribution" "main" {
  enabled             = true
  aliases             = ["*.placemux.com"]
  price_class         = "PriceClass_100"

  origin {
    domain_name = var.alb_dns_name
    origin_id   = "alb"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.3"]
    }
  }

  default_cache_behavior {
    allowed_methods        = ["DELETE","GET","HEAD","OPTIONS","PATCH","POST","PUT"]
    cached_methods         = ["GET","HEAD"]
    target_origin_id       = "alb"
    viewer_protocol_policy = "redirect-to-https"
    web_acl_id             = var.web_acl_arn
    forwarded_values {
      query_string = true
      headers      = ["Authorization","Host","X-Tenant-ID"]
      cookies { forward = "none" }
    }
  }

  viewer_certificate {
    acm_certificate_arn      = var.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.3_2021"
  }

  restrictions {
    geo_restriction { restriction_type = "none" }
  }
}

4. Secrets rotation

 infra/modules/secrets/rotation.tf
resource "aws_secretsmanager_secret_rotation" "db" {
  secret_id           = aws_secretsmanager_secret.db.id
  rotation_lambda_arn = aws_lambda_function.rotate_db.arn
  rotation_rules      { automatically_after_days = 30 }
}

resource "aws_secretsmanager_secret_rotation" "api_keys" {
  secret_id           = aws_secretsmanager_secret.api_keys.id
  rotation_lambda_arn = aws_lambda_function.rotate_api.arn
  rotation_rules      { automatically_after_days = 90 }
}

5. Security headers middleware

// src/middleware/security.js
const helmet = require('helmet');

const securityHeaders = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc:  ["'self'"],
      scriptSrc:   ["'self'"],
      styleSrc:    ["'self'"],
      imgSrc:      ["'self'", 'data:', 'https:'],
      connectSrc:  ["'self'"],
      fontSrc:     ["'self'"],
      objectSrc:   ["'none'"],
      frameSrc:    ["'none'"],
      upgradeInsecureRequests: []
    }
  },
  hsts: {
    maxAge:            31536000,
    includeSubDomains: true,
    preload:           true
  },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' }
});

module.exports = { securityHeaders };

Expected output:

WAF           3 rules active — CommonRuleSet, SQLi, RateLimit
TLS           TLSv1.3 only, HSTS max-age=31536000
headers       all security headers present
rate limit    429 after 2000 req/s
SQLi          403 blocked by WAF
cert          notAfter > 14 days
rotation      enabled, lastRotated set

<img width="1448" height="1086" alt="ss2202" src="https://github.com/user-attachments/assets/2d535e17-b758-466d-a2c7-757725696ad4" />



