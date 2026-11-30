# PhishingGuard

PhishingGuard analyzes pasted email text with a TF-IDF and Logistic Regression model,
then reports rule-based explanations for suspicious patterns and URLs.

## Award

Winner of **Best Open Source use of AI** at **CruzHacks Hacktoberfest 2026** (UC Santa Cruz).

- CruzHacks announcement: [Instagram](https://www.instagram.com/p/DfIKJBQmYRo/?img_index=2) | [Facebook](https://www.facebook.com/CruzHacks/posts/congratulations-to-all-our-wonderful-2026-hacktoberfest-winners-best-use-of-gemm/1774011154734478/)

## Train the email model

1. Download the CSV from the
   [Kaggle Phishing Email Dataset](https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset).
2. Place the CSV in the project (for example, `data\Phishing_Email.csv`).
3. Install dependencies and train the model:

   ```powershell
   python -m pip install -r requirements.txt
   python model.py --train data\Phishing_Email.csv
   ```

The trained classifier is saved as `phishing_model.joblib` and loaded on demand;
the app does not retrain it. The model artifact is local and should not be loaded
from untrusted sources.

## Run the app

```powershell
streamlit run app.py
```