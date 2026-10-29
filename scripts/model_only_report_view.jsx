import React, { useState } from "react";
import { EvidenceChart, ReportSection, RichNarrative, DataComponent, DataTable, useDataApp } from "../../data-app-public.jsx";

const score = value => value == null ? "—" : Number(value).toFixed(4);
const count = value => Number(value).toFixed(1);

export function ReportContent() {
  const { snapshot, reviewedRows, visible, appTitle, canEdit, mode, setAppTitle } = useDataApp();
  const [model, setModel] = useState("logistic_regression");
  const models = reviewedRows("models");
  const phases = reviewedRows("phases").filter(r => r.model === model);
  const scenarios = reviewedRows("scenarios").filter(r => r.model === model);
  const prose = snapshot.researchNarrative || "The controlled model comparison is running. Results will appear after independent validation.";
  return <article className="report-content" aria-label="AIT-ADS model comparison">
    <header className="report-hero">
      <h1 data-data-app-title contentEditable={canEdit && mode === "edit"} suppressContentEditableWarning
        onBlur={canEdit && mode === "edit" ? e => setAppTitle(e.currentTarget.textContent.trim() || appTitle) : undefined}>{appTitle}</h1>
      <RichNarrative id="study:scope" value="Fixed one-second targets · 21 current-second counts · eight held-out scenarios. Development evidence, not independent validation." />
    </header>
    <ReportSection id="study-findings" title="Findings" queryId="models" queryIds={["models","phases","scenarios"]}
      sourceRowsByQuery={{models,phases:reviewedRows("phases"),scenarios:reviewedRows("scenarios")}} showHeading={false}>
      <RichNarrative id="study:findings" value={prose} />
    </ReportSection>
    {visible("model-comparison") && <EvidenceChart id="model-comparison" title="Pooled macro F1 across model families" queryId="models"
      rows={models} sourceRows={models} height={380}
      spec={{type:"horizontalBar",x:"name",y:"pooled_f1",valueDecimals:4,stackable:false}}
      description="Arithmetic means across all declared seeds. See exact seed scores and spread in the evidence table; these are not ensembles." />}
    <DataComponent id="model-table" queryId="models" title="All model summaries" kind="table" sourceRows={models} displayRows={models}>
      <DataTable rows={models} searchable={false} caption="Model means and seed variation" columns={[
        {key:"name",label:"Model"},{key:"pooled_f1",label:"Pooled F1",renderCell:score},{key:"seed_sd",label:"Seed SD",renderCell:score},
        {key:"scenario_f1",label:"Mean scenario F1",renderCell:score},{key:"accuracy",label:"Accuracy",renderCell:score},{key:"seeds",label:"Seeds"}]} />
    </DataComponent>
    <section className="study-detail">
      <label htmlFor="study-model">Inspect model </label>
      <select id="study-model" value={model} onChange={e => setModel(e.target.value)}>
        {models.map(r => <option key={r.model} value={r.model}>{r.name}</option>)}
      </select>
    </section>
    <EvidenceChart id="scenario-comparison" title="Scenario macro F1: selected model and logistic reference" queryId="scenarios"
      rows={scenarios} sourceRows={scenarios} height={380}
      spec={{type:"horizontalBar",x:"scenario",y:"f1",fields:["f1","logistic_f1"],valueDecimals:4,stackable:false}}
      description="Unweighted seed means. Scenario macro F1 omits phases with no true support in that scenario." />
    <EvidenceChart id="phase-comparison" title="Phase F1: selected model and logistic reference" queryId="phases"
      rows={phases} sourceRows={phases} height={430}
      spec={{type:"horizontalBar",x:"phase",y:"f1",fields:["f1","logistic_f1"],valueDecimals:4,stackable:false}} />
    <DataComponent id="phase-table" title="Phase support, correct assignments and false assignments" queryId="phases" kind="table" sourceRows={phases} displayRows={phases}>
      <DataTable rows={phases} caption="Mean counts across fixed seeds; support is unique seconds" columns={[
        {key:"phase",label:"Phase"},{key:"support",label:"Support"},{key:"precision",label:"Precision",renderCell:score},{key:"recall",label:"Recall",renderCell:score},
        {key:"tp",label:"TP mean",renderCell:count},{key:"fp",label:"False assignments mean",renderCell:count}]} />
    </DataComponent>
    <ReportSection id="study-methods" title="Methods and limits" queryId="models" sourceRows={models} showHeading={false}>
      <RichNarrative id="study:methods" value={snapshot.methodsNarrative || "Validation is pending."} />
    </ReportSection>
  </article>;
}
