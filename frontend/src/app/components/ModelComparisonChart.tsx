import React from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/app/components/ui/card';
import {
    BarChart,
    Bar,
    XAxis,
    YAxis,
    CartesianGrid,
    Tooltip,
    Legend,
    ResponsiveContainer,
} from 'recharts';

// Verified unbiased PrimeVul test.jsonl results (n = 24,788 functions, 549 vulnerable)
// Source: reports/v2_0_baseline.json & reports/v2_4_final_eval.json
const comparisonData = [
    { model: 'CodeBERT (v2.0)', f1: 8.5, prAuc: 11.6, fpr: 47.1 },
    { model: 'GraphCodeBERT (v2.0)', f1: 9.3, prAuc: 11.4, fpr: 41.7 },
    { model: 'Qwen2.5-Coder 1.5B (v2.4.2)', f1: 24.6, prAuc: 17.2, fpr: 2.3 },
];

export function ModelComparisonChart() {
    return (
        <Card className="bg-white/60 dark:bg-slate-900/60 backdrop-blur-xl border border-slate-200/60 dark:border-slate-700/60 shadow-sm">
            <CardHeader className="pb-2">
                <CardTitle className="text-lg font-semibold bg-gradient-to-r from-blue-600 via-cyan-500 to-purple-600 bg-clip-text text-transparent flex items-center gap-2">
                    PrimeVul Test Benchmark (n = 24,788 C/C++ functions)
                </CardTitle>
            </CardHeader>
            <CardContent>
                <div className="h-64 md:h-72">
                    <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={comparisonData} margin={{ top: 20, right: 30, left: 20, bottom: 20 }}>
                            <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" opacity={0.4} />
                            <XAxis dataKey="model" stroke="#64748b" tick={{ fontSize: 12 }} />
                            <YAxis domain={[0, 60]} stroke="#64748b" tick={{ fontSize: 12 }} />
                            <Tooltip
                                contentStyle={{
                                    backgroundColor: 'rgba(15, 23, 42, 0.95)',
                                    border: '1px solid #334155',
                                    borderRadius: '12px',
                                    color: '#e2e8f0',
                                }}
                            />
                            <Legend wrapperStyle={{ color: '#64748b', fontSize: 12 }} />
                            <Bar dataKey="f1" fill="#10b981" name="F1 Score (%)" radius={[6, 6, 0, 0]} barSize={22} />
                            <Bar dataKey="prAuc" fill="#6366f1" name="PR-AUC (%)" radius={[6, 6, 0, 0]} barSize={22} />
                            <Bar dataKey="fpr" fill="#ef4444" name="False-Positive Rate (%)" radius={[6, 6, 0, 0]} barSize={22} />
                        </BarChart>
                    </ResponsiveContainer>
                </div>

                <p className="text-sm text-center mt-4 text-slate-600 dark:text-slate-400">
                    Qwen2.5-Coder-1.5B (v2.4.2, 1:5 ratio, calibrated) achieves 2.6× higher F1 (24.6%), +50% PR-AUC (17.2%), and 18× lower FPR (2.3%) than GraphCodeBERT on unseen C/C++ code.
                </p>
                <p className="text-xs text-center mt-2 text-slate-500 dark:text-slate-400">
                    Java (MegaVul test, 5.7% vuln): <strong>F1 48.5%</strong> · <strong>PR-AUC 49.1%</strong> · <strong>ROC-AUC 90.1%</strong> · <strong>FPR 4.6%</strong>. Python &amp; JS Qwen adapters were rejected on OOD Zenodo checks (ROC-AUC 43.6% / 57.5%) — those languages use rules + cross-file taint.
                </p>
            </CardContent>
        </Card>
    );
}
