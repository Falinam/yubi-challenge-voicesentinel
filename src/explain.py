"""Exact additive log-odds explanations for the existing Naive Bayes model."""
from collections import Counter
from .ml import MODEL, tokens

def explain(text, model=MODEL):
    pred=model.predict(text)
    target=max((k for k in model.prior if k!='normal'),key=pred['probabilities'].get)
    x=model.vector(Counter(tokens(text)))
    contributions=[{'feature':w,'log_odds':v*(model.weights[target][w]-model.weights['normal'][w])/model.temperature} for w,v in x.items()]
    contributions.sort(key=lambda r:(-abs(r['log_odds']),r['feature']))
    prior=(model.prior[target]-model.prior['normal'])/model.temperature
    margin=prior+sum(r['log_odds'] for r in contributions)
    counter=[]
    # Remove each of the strongest recognized features in feature space, not text.
    for row in contributions[:5]:
        counter.append({'removed_feature':row['feature'],'resulting_log_odds':margin-row['log_odds']})
    return dict(target=target, reference='normal', prior_log_odds=prior, log_odds=margin,
                contributions=contributions, feature_counterfactuals=counter,
                uncertainty=pred['uncertain'], advisory_only=True)
