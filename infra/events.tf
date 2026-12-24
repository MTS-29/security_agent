resource "aws_cloudwatch_log_group" "events" {
  name              = "/aws/events/secagent"
  retention_in_days = 7
}

resource "aws_cloudwatch_log_resource_policy" "events" {
  policy_name = "secagent-events"
  policy_document = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = ["events.amazonaws.com", "delivery.logs.amazonaws.com"] }
      Action    = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource  = "${aws_cloudwatch_log_group.events.arn}:*"
    }]
  })
}

resource "aws_cloudwatch_event_rule" "test" {
  name  = "secagent-test"
  state = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail        = { eventName = ["ListBuckets", "CreateUser"] }
  })
}

resource "aws_cloudwatch_event_target" "logs" {
  rule = aws_cloudwatch_event_rule.test.name
  arn  = aws_cloudwatch_log_group.events.arn
}