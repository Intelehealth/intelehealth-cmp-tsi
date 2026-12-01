---
id: grievances
title: Grievances
---

# Grievances

A principal can raise a complaint or a request with the fiduciary and follow it to resolution. All functions are under `/api/v1/client/grievance/`.

## Submit

Scope: WRITE. Required: `user_id` (taken from a principal token), `type`, `subject`, `description`.

```bash
curl -X POST https://cms.example.org/api/v1/client/grievance/submit_grievance \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer <token>' \
  -d '{
    "type": "COMPLAINT_REQUEST",
    "subject": "Marketing messages after withdrawal",
    "description": "I withdrew marketing consent on 2 November and still receive messages.",
    "channel": "PORTAL"
  }'
```

`type` is one of:

| Value | Use for |
|---|---|
| `DATA_ACCESS_REQUEST` | A request to see personal data |
| `CORRECTION_REQUEST` | A request to correct personal data |
| `ERASURE_REQUEST` | A request to erase personal data |
| `NOMINATE_REQUEST` | A request to nominate another person |
| `COMPLAINT_REQUEST` | A complaint about how consent or personal data was handled |
| `WITHDRAWAL_REQUEST` | A request to withdraw consent |

The reply carries `reference_number` (for example `DPR00000042`), the reference to quote to the principal, and `grievance_id`. Only a `COMPLAINT_REQUEST` is a grievance: for the other five types `grievance_id` is `null`, and the request is filed in the records of its own right. `reference_number` is always present.

`user_id` is at most 50 characters and `description` at most 2000. `full_name` (optional, at most 100 characters) is the requester's name; without it the `user_id` is used.

A `NOMINATE_REQUEST` may name the nominee with `nominee_id` (at most 50 characters) and `nominee_relationship` (`SPOUSE`, `PARENT`, `CHILD`, `SIBLING`, `OTHER_RELATIVE` or `OTHER`). The nomination is recorded as pending until it is reviewed; it is not in force.

`subject`, `channel` (`PORTAL`, `EMAIL`, `PHONE`, `LETTER`, `IN_PERSON` or `OTHER`), `language`, `consent_record_id` and `attachments` are accepted and checked but not stored yet: the grievance's subject is the name of the right requested and its channel is `PORTAL`. The due date follows the right: 60 days for erasure and complaints, 7 for consent withdrawal, 30 for the rest.

Reference: [`submit_grievance`](/integrator-api/client-grievance-submit-grievance).

## Follow

| Need | Function |
|---|---|
| One grievance, by `grievance_id` or by the `reference_number` quoted to the principal | [`get_grievance`](/integrator-api/client-grievance-get-grievance) |
| All of a principal's grievances | [`list_user_grievances`](/integrator-api/client-grievance-list-user-grievances) |

## Add to a grievance

Add a message without changing the grievance's status. Required: `grievance_id`, `message`.

```bash
curl -X POST https://cms.example.org/api/v1/client/grievance/add_grievance_communication \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer <token>' \
  -d '{"grievance_id": "<grievance id>", "message": "Attaching the message I received on 10 November."}'
```

Attach evidence with [`upload_grievance_attachment`](/integrator-api/client-grievance-upload-grievance-attachment). The file travels base64-encoded in the JSON body as `content_base64`, with `file_name` and `content_type`. Accepted types: `application/pdf`, `image/png`, `image/jpeg`, `text/plain`. A file over the size limit answers 413. Read one back with [`get_grievance_attachment`](/integrator-api/client-grievance-get-grievance-attachment).

## Rate the outcome

Once a grievance is resolved, the principal can rate how it was handled. Required: `grievance_id`, `rating` (a whole number from 1 to 5); `comment` is optional.

Reference: [`submit_grievance_feedback`](/integrator-api/client-grievance-submit-grievance-feedback).
