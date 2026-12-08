import React, { useEffect, useState } from "react";
import { GUARANTEED_CHECKIN_FINGERPRINT, type InterviewCard } from "@lawdie/shared";
import lawdieMark from "./assets/lawdie-mark.png";

export const PopupApp: React.FC = () => {
  const [card, setCard] = useState<InterviewCard | null>(null);
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const unsub = window.workflowRecorder.onPopupInterview((incoming) => {
      setCard(incoming);
      setAnswers({});
      setSubmitting(false);
    });
    return unsub;
  }, []);

  if (!card) {
    return (
      <div className="popup-shell">
        <div className="popup-card">
          <p className="small muted">Waiting for workflow questions...</p>
        </div>
      </div>
    );
  }

  const handleAnswerChange = (questionId: string, value: string) => {
    setAnswers((prev) => ({ ...prev, [questionId]: value }));
  };

  const handleDone = async () => {
    if (submitting) return;
    setSubmitting(true);
    const payload = card.questions.map((q) => ({
      questionId: q.id,
      answer: (answers[q.id] ?? "").trim(),
    }));
    await window.workflowRecorder.submitFromPopup(card.interviewId, payload);
  };

  const handleSkip = async () => {
    if (submitting) return;
    setSubmitting(true);
    await window.workflowRecorder.skipFromPopup(card.interviewId);
  };

  const allAnswered = card.questions.every((q) => (answers[q.id] ?? "").trim().length > 0);

  return (
    <div className="popup-shell">
      <div className="popup-card">
        <div className="popup-header">
          <div className="popup-brand">
            <img className="popup-mark" src={lawdieMark} alt="Lawdie" />
            <span className="eyebrow">
              {card.workflowFingerprint === GUARANTEED_CHECKIN_FINGERPRINT
                ? "Workflow Check-In"
                : "Workflow Detected"}
            </span>
          </div>
          <button
            type="button"
            className="quiet"
            onClick={handleSkip}
            disabled={submitting}
          >
            Skip
          </button>
        </div>

        {/* Rendered strictly as plain React text nodes (no HTML/markdown/links) */}
        <h2 className="popup-title">{card.workflowTitle}</h2>

        <div className="questions-list">
          {card.questions.map((q, idx) => (
            <div key={q.id} className="question-item">
              <div className="question-prompt">
                {idx + 1}. {q.prompt}
              </div>

              {q.inputType === "single_choice" ? (
                <div className="choices-grid">
                  {q.choices.map((choice) => {
                    const selected = answers[q.id] === choice;
                    return (
                      <button
                        key={choice}
                        type="button"
                        disabled={submitting}
                        className={`choice-pill ${selected ? "selected" : ""}`}
                        onClick={() => handleAnswerChange(q.id, choice)}
                      >
                        {choice}
                      </button>
                    );
                  })}
                </div>
              ) : (
                <input
                  type="text"
                  maxLength={500}
                  disabled={submitting}
                  placeholder="Short answer..."
                  value={answers[q.id] ?? ""}
                  onChange={(e) => handleAnswerChange(q.id, e.target.value)}
                />
              )}
            </div>
          ))}
        </div>

        <div className="popup-actions">
          <button
            type="button"
            className="primary"
            disabled={submitting || !allAnswered}
            onClick={handleDone}
          >
            {submitting ? "Saving..." : "Done"}
          </button>
        </div>
      </div>
    </div>
  );
};
