function calculateScore(findings) {
  const weights = {
    critical: 25,
    high: 10,
    medium: 5,
    low: 2,
    info: 0,
  };

  let deductions = 0;
  for (const finding of findings) {
    deductions += weights[finding.severity] || 0;
  }

  const points = Math.max(0, 100 - deductions);

  let grade;
  if (points >= 90) grade = "A";
  else if (points >= 80) grade = "B";
  else if (points >= 70) grade = "C";
  else if (points >= 60) grade = "D";
  else grade = "F";

  return {
    points,
    grade,
    deductions,
    summary: {
      critical: findings.filter((f) => f.severity === "critical").length,
      high: findings.filter((f) => f.severity === "high").length,
      medium: findings.filter((f) => f.severity === "medium").length,
      low: findings.filter((f) => f.severity === "low").length,
      info: findings.filter((f) => f.severity === "info").length,
    },
  };
}

module.exports = { calculateScore };
